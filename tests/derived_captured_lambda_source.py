"""Captured Class source boundaries; no assembler, JVM, account or Guest."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/file);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m


V=load('captured_test_static_fixture','tests/derived_class_void_source.py')
MEM=load('captured_test_member_fixture','tests/derived_class_members_source.py')
PB=load('captured_test_bank_fixture','tests/hidden_class_bank_policy_source.py')
C=load('captured_test_contract','scripts/derived-captured-lambda-source.py')
B=load('captured_test_bank','scripts/hidden-class-bank-captured-source.py')
N,R=V.N,V.R
u2=lambda n:struct.pack('>H',n)


def captured_class(*,field_access=18,field_descriptor='Ljava/lang/Class;',class_access=0x1030):
    c=MEM.CF('example/Caller$$Lambda');iface=c.cls('java/security/PrivilegedAction')
    declared=[];refs=[]
    for name,desc in [('arg$1',field_descriptor),('arg$2','Ljava/lang/ClassLoader;')]:
        n,d=c.utf(name),c.utf(desc);declared.append(u2(field_access)+u2(n)+u2(d)+u2(0))
        nt=c.add(b'\x0c'+u2(n)+u2(d));refs.append(c.add(b'\x09'+u2(c.this)+u2(nt)))
    oc=c.methodref('java/lang/Object','<init>','()V')
    c.method('<init>','('+field_descriptor+'Ljava/lang/ClassLoader;)V',2,
             b'\x2a\xb7'+u2(oc)+b'\x2a\x2b\xb5'+u2(refs[0])+b'\x2a\x2c\xb5'+u2(refs[1])+b'\xb1')
    c.method('run','()Ljava/lang/Object;',1,b'\x01\xb0')
    return(bytes.fromhex('cafebabe00000041')+u2(len(c.cp)+1)+b''.join(c.cp)+u2(class_access)+u2(c.this)+u2(c.parent)+
           u2(1)+u2(iface)+u2(2)+b''.join(declared)+u2(2)+b''.join(c.methods)+u2(0))


def interface_class():
    c=MEM.CF('java/security/PrivilegedAction');c.method('run','()Ljava/lang/Object;',0x401)
    return c.bytes().replace(u2(1)+u2(c.this)+u2(c.parent),u2(0x601)+u2(c.this)+u2(c.parent),1)


class CapturedLambdaSource(unittest.TestCase):
    def setUp(self):
        self.fixture=V.VoidSource();self.fixture.setUp();self.write=self.fixture.write;self.directory=self.fixture.directory

    def tearDown(self):self.fixture.tearDown()

    def inputs(self,blob=None):
        parent,previous,_,prefix,_=self.fixture.inputs();blob=captured_class()if blob is None else blob
        cf=self.write('lambda.class',blob);host_blob=V.classfile('example/Caller','invoke','()Ljava/lang/Object;');host=self.write('caller.class',host_blob)
        archive=self.directory/'caller.jar'
        with zipfile.ZipFile(archive,'w')as z:z.writestr('example/Caller.class',host_blob)
        iface=self.write('action.class',interface_class());index=self.directory/'types.zip'
        types=[dict(id=i,name=name,defining_loader='bootstrap',source_sha256=iface['digest']['sha256']if i==4 else None)for i,name in[(1,'java/lang/Object'),(2,'java/lang/Class'),(3,'java/lang/ClassLoader'),(4,'java/security/PrivilegedAction'),(19,'V')]]
        types.append(dict(id=5,name='example/Caller',defining_loader='vanilla-application',source_sha256=host['digest']['sha256']))
        with zipfile.ZipFile(index,'w')as z:z.writestr('types.jsonl',''.join(json.dumps(x)+'\n'for x in types))
        capture=self.write('request.json',dict(parent_build=parent,classfile=cf,offset=0,length=len(blob),initialize=1,definition_flags=7,
          lookup_class=dict(represented_type_id=5,loader_index=2,module_index=4,oop=123),name=dict(text='example/Caller$$Lambda'),
          loader_argument=dict(oop=234),protection_domain=dict(oop=345),class_data=dict(oop=0)))
        proof=self.write('proof.json',dict(schema=C.SCHEMA,verified=True,parent_build=parent,capture=capture,class_file=cf,
          raw_class_name='example/Caller$$Lambda',requested_binary_name='example/Caller$$Lambda',initialize=1,definition_flags=7,
          host=dict(type_id=5,name='example/Caller',source_sha256=host['digest']['sha256'],class_file=host,archive=N.artifact(archive),
            jar_entry='example/Caller.class',loader=2,module=4,nest_host_type_id=5,nest_host_name='example/Caller'),
          interfaces=[dict(type_id=4,name='java/security/PrivilegedAction',method_uid=35,class_file=iface)],runtime_type_index=N.artifact(index),
          type_ids={'Ljava/lang/Object;':1,'Ljava/lang/Class;':2,'Ljava/lang/ClassLoader;':3,'Ljava/security/PrivilegedAction;':4,'V':19}))
        return parent,previous,capture,prefix,cf,proof

    def reserve(self,a):return N.reserve_namespace(*a[:3],capacity_per_template=2,profile=C.PROFILE,definition_source=a[5])

    def test_fresh_instance_identity_layout_and_no_static_root_bank(self):
        a=self.inputs();m=self.reserve(a);s=m['slots'][0]
        self.assertEqual(m['all_slots'][:-2],N.read(a[1])['all_slots'])
        self.assertEqual((m['type_capacity'],m['method_capacity'],m['field_capacity']),(103,307,205))
        self.assertEqual([f['id']for f in s['fields']],[201,202]);self.assertEqual(s['layout']['fields'],s['fields'])
        self.assertEqual((s['layout']['payload_bytes'],s['layout']['reference_prefix']),(16,2))
        self.assertEqual([m['frame_flags']for m in s['methods']],[5,4]);self.assertIsNone(s['initializer'])
        self.assertNotIn('static_field',s);self.assertEqual(m['additional_definition_root_cells'],0)

    def test_runtime_prepare_keeps_real_fields_ctor_SAM_and_source_prefix(self):
        a=self.inputs();m=self.reserve(a)
        prepared,caps=R._prepare({},N.read(a[3]),N.read(a[1])['all_slots'],m,N.checked(a[4]).read_bytes(),{r:dict(role=r)for r in R.ROLES})
        self.assertEqual(caps['fields'],201);self.assertEqual(prepared['slots'],m['slots'])
        names=[];ranges=[[]for _ in range(101)]
        rows=[dict(id=i)for i in range(201)];R._append_static_fields(rows,names,ranges,[m['slots'][0]])
        self.assertEqual(ranges[-1],[201,2]);self.assertEqual([x['address_map']for x in rows[-2:]],[201,202])

    def test_wrong_flags_ClassData_name_loader_and_host_never_reserve(self):
        for key,value in [('definition_flags',3),('class_data',dict(oop=1)),('name',dict(text='example/Wrong$$Lambda')),
                          ('loader_argument',dict(oop=0)),('initialize',0)]:
            a=self.inputs();req=N.read(a[2]);req[key]=value;cap=self.write('bad-request.json',req);proof=N.read(a[5]);proof['capture']=cap;ref=self.write('bad-proof.json',proof)
            with self.subTest(key=key),self.assertRaises(ValueError):
                N.reserve_namespace(a[0],a[1],cap,capacity_per_template=2,profile=C.PROFILE,definition_source=ref)

    def test_primitive_or_nonfinal_capture_and_nonfinal_class_rejected(self):
        for kw in[dict(field_access=2),dict(field_descriptor='I'),dict(class_access=0x1020)]:
            with self.subTest(kw=kw),self.assertRaises(ValueError):self.reserve(self.inputs(captured_class(**kw)))

    def test_runtime_index_must_bind_exact_original_host_and_interface_bytes(self):
        for tid in(4,5):
            a=self.inputs();proof=N.read(a[5])
            with zipfile.ZipFile(N.checked(proof['runtime_type_index']))as z:rows=[json.loads(x)for x in z.open('types.jsonl')]
            for row in rows:
                if row['id']==tid:row['source_sha256']='0'*64
            index=self.directory/'bad-types.zip'
            with zipfile.ZipFile(index,'w')as z:z.writestr('types.jsonl',''.join(json.dumps(x)+'\n'for x in rows))
            proof['runtime_type_index']=N.artifact(index);ref=self.write('bad-index-proof.json',proof)
            with self.subTest(type_id=tid),self.assertRaises(ValueError):
                N.reserve_namespace(*a[:3],capacity_per_template=2,profile=C.PROFILE,definition_source=ref)

    def test_layout_mirror_nest_or_type_identity_cannot_be_relabelled(self):
        a=self.inputs();m=self.reserve(a)
        for key,value in [('offset',8),('reference',False),('width',4)]:
            s=copy.deepcopy(m['slots'][0]);s['fields'][0][key]=value;s['layout']['fields']=s['fields']
            with self.subTest(key=key),self.assertRaises(ValueError):R._slot_shape(s,101,303,201)
        s=copy.deepcopy(m['slots'][0]);s['effective_nest_host']=101
        with self.assertRaises(ValueError):R._slot_shape(s,101,303,201)

    def test_following_legacy_reservation_keeps_all_instance_Field_IDs(self):
        a=self.inputs();m=self.reserve(a);previous=self.write('next-previous.json',m)
        glob=self.write('next-globals.asm',f'boom_runtime_type_map DWORD 052545950h,2,{m["runtime_rows"]},103\n'.encode())
        uf=self.write('next-fields.asm',f'boom_java_unsafe_field_pool DWORD 055464D50h,2,103,205\n QWORD 0\n QWORD 0\n QWORD 0\n DWORD {m["name_units"]},1,0,0,9,64\n'.encode())
        metadata=self.write('next-metadata.json',dict(derived_namespace=previous,units=[dict(role='runtime-globals',assembly=glob),dict(role='Unsafe-field-pool',assembly=uf)]))
        parent=self.write('next-parent.json',dict(linked=True,metadata_candidate=metadata))
        blob=V.classfile('java/lang/invoke/LambdaForm$DMH','invokeStatic',V.OLD);cf=self.write('next.class',blob)
        capture=self.write('next-capture.json',dict(parent_build=parent,classfile=cf,offset=0,length=len(blob),initialize=1,definition_flags=10,
          lookup_class=dict(represented_type_id=4925,loader_index=0,module_index=0),name=dict(text='java/lang/invoke/LambdaForm$DMH'),
          loader_argument=dict(oop=0),protection_domain=dict(oop=0),class_data=dict(type_id=4925)))
        result=N.reserve_namespace(parent,previous,capture,profile='lambdaform-dmh-static',capacity_per_template=1)
        self.assertEqual(result['all_slots'][:-1],m['all_slots']);self.assertEqual(result['slots'][0]['static_field']['id'],205)
        self.assertEqual(result['slots'][0]['methods'][0]['id'],307);self.assertEqual(result['slots'][0]['type_id'],103)

    def member_model(self):
        a=self.inputs();proof=N.read(a[5]);old=MEM.sources();old['MHRM']=old['MHRM'].replace(' DWORD 1,48,0,9,5,1,0,0',' DWORD 1,48,2,9,5,1,0,0')
        off=[0]*12+[1,0,1,15];header=' DWORD '+','.join(map(str,off))+'\n QWORD OFFSET boom_class7,OFFSET boom_t16\n'
        old['MHRM']=old['MHRM'].replace('mhmm_classes LABEL BYTE\n',header+'mhmm_classes LABEL BYTE\n')
        value=MEM.API.project_captured(N.checked(a[4]).read_bytes(),N.checked(proof['host']['class_file']).read_bytes(),definition_source=a[5],
          host_class_id=5,host_Class_SHA256=proof['host']['source_sha256'],slots=[dict(type_id=20,first_method_uid=60),dict(type_id=21,first_method_uid=62)],
          type_ids=proof['type_ids'],definition_flags=7,sources=old)
        return value,old

    def test_members_keep_real_ctor_outside_NMTH_and_append_interface_nest(self):
        m,old=self.member_model();self.assertEqual([r['slot']for r in m['NMTH_rows']],[1,1]);self.assertEqual([r['UID']for r in m['MHCT_rows']],[61,63])
        self.assertEqual(m['ClassRows64'][0]['ClassRows64'][4:8],[5,1,1,1]);self.assertFalse(m['symbolic_REF8_resolution_provided'])
        new,proof=MEM.API.append_assemblies(m,old)
        self.assertTrue(all(proof[k]['complete_source_inverse_equal']for k in old))
        self.assertIn(' DWORD 0\n DWORD 4\nALIGN 8\nmhmm_class_method_ranges',new['MHRM'])
        self.assertTrue(new['MHRM'].endswith(old['MHRM'][old['MHRM'].index('\n.code\n'):]))

    def test_bank_v5_preserves_legacy_and_rejects_typed_ClassData_policy(self):
        fixture=PB.HiddenBankPolicySource();fixture.setUp()
        try:model,slots,blobs=fixture.model()
        finally:fixture.tearDown()
        model['template_definition_sources']=[None,None]
        self.assertEqual(B.data_assembly_v5(model,slots,blobs).replace('h,5,256,','h,4,256,'),PB.B.data_assembly_v4(model,slots,blobs))
        a=self.inputs();proof=N.read(a[5]);model['template_definition_sources'].append(a[5]);blob=N.checked(a[4]).read_bytes();blobs.append(blob)
        model['template_sha256s'].append(hashlib.sha256(blob).hexdigest());model['template_internal_names'].append(proof['raw_class_name']);model['template_defined_names'].append(proof['requested_binary_name'])
        p=dict(profile=3,lookup_type_id=5,loader_index=2,module_index=4,flags=7,initialize_mask=2,class_data_mode=3,class_data_type_id=0,
          class_flags=2,nullable_initializer=1,static_root_cells=0,method_count=2);model['template_policies'].append(p)
        slots.append(dict(type_id=102,template_index=2,class_root_index=102,class_descriptor='boom_class102',type_descriptor='boom_t102',class_root_symbol='test_class_roots',static_root_cells=0,first_method_uid=304,method_count=2))
        asm=B.data_assembly_v5(model,slots,blobs);self.assertIn(' DWORD 3,5,2,4,7,2,3,0\n QWORD 0\n DWORD 2,1,0,2',asm)
        bad=copy.deepcopy(model);bad['template_policies'][-1]['class_data_mode']=2
        with self.assertRaises(ValueError):B.data_assembly_v5(bad,slots,blobs)


if __name__=='__main__':unittest.main()
