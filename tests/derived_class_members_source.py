"""Classfile-driven append guards and independent original Row144 rendering."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

API=load('derived_member_test_API',ROOT/'scripts/derived-class-members-source.py')
OLD=load('derived_member_original_reflection',ROOT/'scripts/normal-methods-source.py')
CF=load('derived_member_Class_encoder',ROOT/'tests/method_handle_sigpoly_call_source.py').Classfile

def row(owner=5):
    return dict(owner=owner,slot=0,modifiers=8,name='old',parameters=[],return_type=19,exceptions=[],unavailable=False,
        signature=None,annotations=None,parameter_annotations=None,annotation_default=None,type_annotations=None)

def normal_meta(records,ranges):
    return dict(type_capacity=20,records=records,ranges=ranges,method_class=6,string_class=7,
        arrays={'[Ljava/lang/reflect/Method;':dict(tag_symbol='boom_t16'),'[Ljava/lang/Class;':dict(tag_symbol='boom_t17'),'[B':dict(primitive_tag=264)},
        constructor=dict(method=99),string_value_offset=0,string_coder_offset=12,compact_strings=True)

def sources():
    records=[row()];ranges=[dict(first=0,count=0,status=1)for _ in range(20)];ranges[5]=dict(first=0,count=1,status=1)
    nmth='option casemap:none\n'+OLD.data(normal_meta(records,ranges))+'\n.code\nold_native PROC\n ret\nold_native ENDP\nEND\n'
    host=' DWORD 1,48,0,9,5,1,0,0\n QWORD 0\n DWORD 3,1,0,0\n QWORD 0\n'
    zero=' DWORD 0,0,0,0,0,0,0,0\n QWORD 0\n DWORD 0,0,0,0\n QWORD 0\n'
    mhrm=('option casemap:none\n.const\nboom_mhn_method_owner_pool DWORD 04D485250h,1,128,4096\n'
        ' DWORD 40,15,8,0\n QWORD OFFSET boom_normal_method_pool\n'
        'boom_mhn_method_pool DWORD 04D48524Dh,1,512,20\n DWORD 8,40\n QWORD OFFSET mhmm_namespace_types\n'
        'mhmm_classes LABEL BYTE\n'+zero*5+host+zero*2+'ALIGN 4\nmhmm_interface_holders LABEL DWORD\n DWORD 0\n'
        'ALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n'+' DWORD 0,0\n'*8+
        'ALIGN 4\nmhmm_method_facts LABEL BYTE\n BYTE '+','.join('0'for _ in range(40))+'\n'
        'ALIGN 4\nmhmm_namespace_types LABEL DWORD\n DWORD 0\n.code\nold_resolver PROC\n ret\nold_resolver ENDP\nEND\n')
    mhct=('option casemap:none\n.const\nboom_mhn_call_target_pool DWORD 05443484Dh,1,128,1\n'
        ' DWORD 40,8,32,144,1,0,0,0\nboom_mhn_call_target_rows LABEL BYTE\n DWORD 20,5,8,1\n QWORD OFFSET boom_m20,0\nEND\n')
    return dict(NMTH=nmth,MHRM=mhrm,MHCT=mhct)

def fixture(*,name='pkg/Derived',access=8,native=False,constructor=False,annotation=False,entry='invoke',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;'):
    c=CF(name);c.method(entry,descriptor,access,None if native else b'\x2a\xb0',annotation)
    c.method('<clinit>','()V',8,b'\xb1')
    if constructor:c.method('<init>','()V',1,b'\xb1')
    h=CF('pkg/Host');return c.bytes(),h.bytes()

def project(raw=None,host=None,**kw):
    a,b=fixture();raw=a if raw is None else raw;host=b if host is None else host
    p=dict(host_class_id=5,host_Class_SHA256=hashlib.sha256(host).hexdigest(),slots=[dict(type_id=20,first_method_uid=60),dict(type_id=21,first_method_uid=62)],
        type_ids={'Ljava/lang/Object;':1,'V':19},definition_flags=10,sources=sources())
    p.update(kw);return API.project(raw,host,**p)

class DerivedClassMembersTests(unittest.TestCase):
    def test_generic_static_name_and_full_signature_already_project_without_name_switch(self):
        descriptor='(Ljava/lang/Object;ILjava/lang/Object;)Ljava/lang/Object;'
        for name in('collector','another$entry'):
            with self.subTest(name=name):
                raw,host=fixture(entry=name,descriptor=descriptor,annotation=True)
                m=project(raw,host,type_ids={'Ljava/lang/Object;':1,'I':18,'V':19})
                self.assertEqual((m['members'][0]['name'],m['members'][0]['descriptor'],m['members'][0]['declared_slot']),
                                 (name,descriptor,0))
                self.assertEqual(m['NMTH_rows'][0]['parameters'],[1,18,1])
                self.assertEqual(m['members'][0]['Code_SHA256'],hashlib.sha256(b'\x2a\xb0').hexdigest())
                self.assertIsNotNone(m['NMTH_rows'][0]['annotations'])
                self.assertEqual([r['UID']for r in m['MHCT_rows']],[60,62])
                _,proof=API.append_assemblies(m,sources())
                self.assertTrue(all(proof[k]['complete_source_inverse_equal']for k in('NMTH','MHRM','MHCT')))

    def test_real_classfile_slots_attrs_and_gaps(self):
        m=project();self.assertEqual(m['new_method_capacity'],64);self.assertEqual(m['new_class_capacity'],22)
        self.assertEqual([r['UID']for r in m['MHCT_rows']],[60,62]);self.assertEqual([r['ordinal']for r in m['NMTH_rows']],[1,2])
        self.assertEqual([r['ClassRows64'][4]for r in m['ClassRows64']],[20,21]);self.assertEqual(m['caller_sensitive'],0)
        self.assertTrue(m['clinit_excluded_from_NMTH_and_MHCT']);self.assertFalse(m['new_Code_compilation_or_runtime_admission'])
    def test_complete_source_inverse_and_old_code_exact(self):
        old=sources();m=project(sources=old);new,proof=API.append_assemblies(m,old)
        for key in old:
            self.assertTrue(proof[key]['complete_source_inverse_equal'])
        for key in ('NMTH','MHRM'):
            self.assertTrue(new[key].endswith(old[key][old[key].index('\n.code\n'):]))
        after=API.inspect_sources(new,5);self.assertEqual((after['type_capacity'],after['class_capacity'],after['method_capacity'],after['normal_method_rows']),(22,22,64,3))
        self.assertEqual(after['type_descriptor_prefix_capacity'],20)
        self.assertIn(' DWORD 60,20,8,1\n QWORD OFFSET boom_m60,0\n',new['MHCT'])
        self.assertNotIn('DWORD 61,20,',new['MHCT'])
    def test_independent_original_row144_renderer(self):
        m=project();r=m['NMTH_rows'][0];text,payload=API._normal_row(r)
        meta=normal_meta([dict(r)],[]);original=OLD.data(meta);prefix='normal_method_rows LABEL BYTE\n';section=original.split(prefix,1)[1]
        expected=section.replace('normal_method_0_','normal_method_1_')
        self.assertEqual(text+payload,expected)
    def test_original_raw_annotation_bytes_preserved(self):
        raw,h=fixture(annotation=True);m=project(raw,h);self.assertIsNotNone(m['NMTH_rows'][0]['annotations'])
        self.assertEqual(m['NMTH_rows'][0]['annotations'],m['members'][0]['raw_reflection_attributes']['annotations'])
    def test_changed_host_sha_rejected(self):
        with self.assertRaises(ValueError):project(host_Class_SHA256='0'*64)
    def test_cross_package_rejected(self):
        r,h=fixture(name='other/Derived')
        with self.assertRaises(ValueError):project(r,h)
    def test_nestmate_and_strong_domains_deferred(self):
        for value in(11,14,0):
            with self.subTest(flags=value),self.assertRaises(ValueError):project(definition_flags=value)
    def test_no_native_abstract_or_instance_targets(self):
        for access in(1,0x408,0x108):
            r,h=fixture(access=access,native=bool(access&0x500))
            with self.subTest(access=access),self.assertRaises(ValueError):project(r,h)
    def test_constructor_domain_rejected(self):
        r,h=fixture(constructor=True)
        with self.assertRaises(ValueError):project(r,h)
    def test_uid_collision_and_overlap_rejected(self):
        for slots in[[dict(type_id=20,first_method_uid=39)],
                      [dict(type_id=20,first_method_uid=60),dict(type_id=21,first_method_uid=61)]]:
            with self.subTest(slots=slots),self.assertRaises(ValueError):project(slots=slots)
    def test_old_type_ids_cannot_shift(self):
        with self.assertRaises(ValueError):project(slots=[dict(type_id=19,first_method_uid=60)])
    def test_missing_or_out_of_prefix_signature_type_rejected(self):
        for mapping in[{'V':19},{'Ljava/lang/Object;':20,'V':19}]:
            with self.subTest(mapping=mapping),self.assertRaises(ValueError):project(type_ids=mapping)
    def test_old_sources_changed_after_projection_rejected(self):
        m=project();old=sources();old['MHCT']=old['MHCT'].replace('boom_m20','boom_m21')
        with self.assertRaises(ValueError):API.append_assemblies(m,old)
    def test_raw_entry_injection_rejected(self):
        m=project();m['MHCT_rows'][0]['entry']='boom_m60\nPUBLIC forged'
        with self.assertRaises(ValueError):API.append_assemblies(m,sources())
    def test_source_holes_and_native_capacities_not_silently_accepted(self):
        old=sources();old['MHRM']=old['MHRM'].replace(' DWORD 8,40\n',' DWORD 9,40\n')
        with self.assertRaises(ValueError):project(sources=old)


class NamedDerivedMembersTests(unittest.TestCase):
    def setUp(self):
        self.P=load('derived_named_source_fixture',ROOT/'tests/hidden_class_bank_policy_source.py')
        self.fixture=self.P.HiddenBankPolicySource();self.fixture.setUp()
        a=self.fixture.injected_inputs();N=self.P.N;request=N.read(a[2]);proof=N.read(a[5])
        request['lookup_class']['represented_type_id']=5
        capture=self.fixture.write('member-request.json',request)
        proof['capture']=capture;proof['host']['type_id']=proof['host']['nest_host_type_id']=5
        self.source=self.fixture.write('member-proof.json',proof);self.proof=proof
        self.raw=Path(a[4]['path']).read_bytes();self.host=Path(proof['host']['class_file']['path']).read_bytes()
        self.old=sources();self.old['MHRM']=self.old['MHRM'].replace(' DWORD 1,48,0,9,5,1,0,0',' DWORD 1,48,2,9,5,1,0,0')
        self.arguments=dict(host_class_id=5,host_Class_SHA256=hashlib.sha256(self.host).hexdigest(),
            slots=[dict(type_id=20,first_method_uid=60),dict(type_id=21,first_method_uid=62)],
            type_ids={'Ljava/lang/Object;':1,'Ljava/lang/invoke/MethodHandle;':10,'[Ljava/lang/Object;':17},
            definition_flags=3,sources=self.old,definition_source=self.source)

    def tearDown(self):self.fixture.tearDown()

    def named(self,**changes):
        args=dict(self.arguments);args.update(changes);return API.project_named(self.raw,self.host,**args)

    def test_named_Code_and_full_signature_types_and_source_host_nest(self):
        m=self.named();self.assertEqual(m['raw_class_name'],'InjectedInvoker');self.assertEqual(m['defined_name'],'example/Caller$$InjectedInvoker')
        self.assertEqual([x['UID']for x in m['MHCT_rows']],[60,61,62,63])
        self.assertEqual([x['parameters']for x in m['members']],[[10,17],[10,1,17]])
        self.assertEqual([x['ClassRows64'][2:6]for x in m['ClassRows64']],[[2,9,5,1],[2,9,5,1]])
        self.assertEqual(m['lookup_module'],4);self.assertTrue(m['zero_fields_NoWork'])
        self.assertEqual([x['Code_SHA256']for x in m['members']],[hashlib.sha256(bytes.fromhex(h)).hexdigest()for h in('2a2bb6000cb0','2a2b2cb60011b0')])
        self.assertEqual(m['new_method_capacity'],64)

    def test_named_complete_source_inverse_and_both_real_static_entries(self):
        m=self.named();new,proof=API.append_assemblies(m,self.old)
        self.assertTrue(all(proof[k]['complete_source_inverse_equal']for k in self.old))
        self.assertEqual(API.inspect_sources(new,5)['normal_method_rows'],5)
        self.assertIn(' DWORD 61,20,8,1\n QWORD OFFSET boom_m61,0\n',new['MHCT'])
        self.assertIn(' DWORD 1,34,2,9,5,1,0,0\n',new['MHRM'])
        self.assertNotIn(' DWORD 1,34,2,9,20,1,0,0\n',new['MHRM'])

    def test_named_wrong_source_host_and_hash_are_rejected(self):
        for args in(dict(host_class_id=6),dict(host_Class_SHA256='0'*64)):
            with self.subTest(args=args),self.assertRaises(ValueError):self.named(**args)

    def test_named_source_flags_name_nest_and_loader_module_are_exact(self):
        mutations=[('definition_flags',10),('requested_binary_name','example/Wrong$$InjectedInvoker')]
        for key,value in mutations:
            proof=copy.deepcopy(self.proof);proof[key]=value;ref=self.fixture.write('wrong-member-proof.json',proof)
            with self.subTest(key=key),self.assertRaises(ValueError):self.named(definition_source=ref)
        for key,value in [('loader',0),('module',0),('nest_host_type_id',6)]:
            proof=copy.deepcopy(self.proof);proof['host'][key]=value;ref=self.fixture.write('wrong-host-proof.json',proof)
            with self.subTest(key=key),self.assertRaises(ValueError):self.named(definition_source=ref)

    def test_actual_host_row_loader_and_nest_must_match_source(self):
        for before,after in [(' DWORD 1,48,2,9,5,1,0,0',' DWORD 1,48,0,9,5,1,0,0'),
                            (' DWORD 1,48,2,9,5,1,0,0',' DWORD 1,48,2,9,4,1,0,0')]:
            old=copy.deepcopy(self.old);old['MHRM']=old['MHRM'].replace(before,after)
            with self.subTest(after=after),self.assertRaises(ValueError):self.named(sources=old)

    def test_named_exact_array_dependency_is_not_erased(self):
        ids=dict(self.arguments['type_ids']);del ids['[Ljava/lang/Object;']
        with self.assertRaises(ValueError):self.named(type_ids=ids)

    def test_legacy_project_does_not_accept_named_cross_package_or_flags(self):
        args=dict(self.arguments);args.pop('definition_source')
        with self.assertRaises(ValueError):API.project(self.raw,self.host,**args)

if __name__=='__main__':unittest.main()
