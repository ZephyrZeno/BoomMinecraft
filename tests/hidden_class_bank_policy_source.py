"""Source-only checks for per-template hidden definition identity and domains."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s)
    sys.modules[name]=m;s.loader.exec_module(m);return m


B=load('hidden_policy_test_bank',ROOT/'scripts/hidden-class-bank-policy-source.py')
V=load('hidden_policy_test_source_fixture',ROOT/'tests/derived_class_void_source.py')
N,R=V.N,V.R


def injected_class():
    constants=[(1,'InjectedInvoker'),(7,1),(1,'java/lang/Object'),(7,3),(1,'invoke_V'),
        (1,'(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;'),
        (1,'java/lang/invoke/MethodHandle'),(7,7),(1,'invokeExact'),(1,'([Ljava/lang/Object;)Ljava/lang/Object;'),
        (12,(9,10)),(10,(8,11)),(1,'reflect_invoke_V'),
        (1,'(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'),
        (1,'(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;'),(12,(9,15)),(10,(8,16)),(1,'Code')]
    cp=[]
    for tag,value in constants:
        if tag==1:
            b=value.encode();cp.append(bytes([tag])+struct.pack('>H',len(b))+b)
        elif tag==7:cp.append(bytes([tag])+struct.pack('>H',value))
        else:cp.append(bytes([tag])+struct.pack('>HH',*value))
    def method(name,desc,code,slots):
        payload=struct.pack('>HHI',slots,slots,len(code))+code+struct.pack('>HH',0,0)
        return struct.pack('>HHHHHI',8,name,desc,1,18,len(payload))+payload
    return(bytes.fromhex('cafebabe00000041')+struct.pack('>H',len(cp)+1)+b''.join(cp)+
        struct.pack('>HHHHHH',34,2,4,0,0,2)+method(5,6,bytes.fromhex('2a2bb6000cb0'),2)+
        method(13,14,bytes.fromhex('2a2b2cb60011b0'),3)+b'\0\0')


class HiddenBankPolicySource(V.VoidSource):
    """Use normal namespace inputs; no JVM, assembler or runtime is involved."""
    def injected_inputs(self):
        parent,previous,_,base,_=self.inputs()
        blob=injected_class();ref=self.write('injected.class',blob)
        host_blob=V.classfile('example/Caller','invoke','(Ljava/lang/Object;)Ljava/lang/Object;')
        host_ref=self.write('host.class',host_blob)
        archive=self.directory/'host.jar'
        with zipfile.ZipFile(archive,'w')as z:z.writestr('example/Caller.class',host_blob)
        capture=self.write('request.json',dict(parent_build=parent,classfile=ref,offset=0,length=len(blob),initialize=1,definition_flags=3,
            lookup_class=dict(represented_type_id=42,loader_index=2,module_index=4,oop=123),name=dict(text='example/Caller$$InjectedInvoker'),
            loader_argument=dict(oop=234),protection_domain=dict(oop=345),class_data=dict(oop=123,type_id=4484)))
        proof=self.write('proof.json',dict(schema='source_bound_injected_invoker_definition_v1',verified=True,parent_build=parent,capture=capture,class_file=ref,
            raw_class_name='InjectedInvoker',requested_binary_name='example/Caller$$InjectedInvoker',initialize=1,definition_flags=3,
            host=dict(type_id=42,name='example/Caller',source_sha256=host_ref['digest']['sha256'],class_file=host_ref,archive=N.artifact(archive),
                jar_entry='example/Caller.class',loader=2,module=4,nest_host_type_id=42,nest_host_name='example/Caller')))
        return parent,previous,capture,base,ref,proof

    def test_injected_namespace_preserves_raw_name_app_domain_and_NoWork(self):
        a=self.injected_inputs();m=N.reserve_namespace(*a[:3],capacity_per_template=2,profile='caller-sensitive-injected-invoker',definition_source=a[5])
        self.assertEqual(m['field_capacity'],N.read(a[1])['field_capacity']);self.assertEqual(m['additional_definition_root_cells'],0)
        self.assertEqual(m['raw_class_name'],'InjectedInvoker');self.assertEqual(m['defined_name'],'example/Caller$$InjectedInvoker')
        g=m['slots'][0];self.assertEqual(g['fields'],[]);self.assertNotIn('static_field',g);self.assertIsNone(g['initializer'])
        self.assertEqual([x['frame_flags']for x in g['methods']],[4,4]);self.assertEqual(g['effective_nest_host'],42)
        self.assertEqual(g['access_domain_alias'],42);self.assertEqual(g['class_mirror']['flags'],2)
        prepared,caps=R._prepare({},N.read(a[3]),N.read(a[1])['all_slots'],m,Path(a[4]['path']).read_bytes(),{k:dict(role=k)for k in R.ROLES})
        self.assertEqual(caps['fields'],201);self.assertEqual(prepared['slots'],m['slots'])

    def test_injected_request_name_ClassData_loader_and_flags_are_exact(self):
        for key,value in [('name',dict(text='example/Wrong$$InjectedInvoker')),('class_data',dict(oop=456,type_id=4484)),
                          ('loader_argument',dict(oop=0)),('definition_flags',10),('initialize',0)]:
            a=self.injected_inputs();request=N.read(a[2]);request[key]=value;capture=self.write('bad-request.json',request)
            proof=N.read(a[5]);proof['capture']=capture;source=self.write('bad-proof.json',proof)
            with self.subTest(key=key),self.assertRaises(ValueError):
                N.reserve_namespace(a[0],a[1],capture,capacity_per_template=2,profile='caller-sensitive-injected-invoker',definition_source=source)

    def test_injected_static_field_clinit_mirror_and_alias_cannot_be_relabelled(self):
        a=self.injected_inputs();m=N.reserve_namespace(*a[:3],capacity_per_template=2,profile='caller-sensitive-injected-invoker',definition_source=a[5])
        for key,value in [('fields',[{}]),('initializer',1),('access_domain_alias',0),('effective_nest_host',101)]:
            slot=copy.deepcopy(m['slots'][0]);slot[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):R._slot_shape(slot,101,303,201)
        slot=copy.deepcopy(m['slots'][0]);slot['class_mirror']['flags']=3
        with self.assertRaises(ValueError):R._slot_shape(slot,101,303,201)

    def test_zero_field_ranges_do_not_consume_Field_IDs(self):
        rows=[dict(id=0)];names=[65];ranges=[[0,1]]
        R._append_static_fields(rows,names,ranges,[dict(type_id=1,fields=[],initializer=None)])
        self.assertEqual(rows,[dict(id=0)]);self.assertEqual(names,[65]);self.assertEqual(ranges,[[0,1],[1,0]])

    def model(self):
        old=V.classfile('java/lang/invoke/LambdaForm$MH','invoke','(Ljava/lang/Object;)Ljava/lang/Object;');new=injected_class()
        blobs=[old,new];hashes=[hashlib.sha256(b).hexdigest()for b in blobs]
        model=dict(classfile_sha256=hashes[0],template_sha256s=hashes,template_internal_names=['java/lang/invoke/LambdaForm$MH','InjectedInvoker'],
            template_defined_names=['java/lang/invoke/LambdaForm$MH','example/Caller$$InjectedInvoker'],nominal_internal_name='java/lang/invoke/LambdaForm$MH',
            baseline_type_capacity=100,source_epoch=3,namespace_token=5,flags=10,profile=1,initialize_mask=2,
            lookup_type_id=4925,class_data_type_id=4925,Class_type_id=4484,String_type_id=4680,byte_array_type_id=53660,
            Class_reference_prefix=14,Class_field_offsets=dict(classData=32,classLoader=24,module=16,name=8),original_native_uid=41577,
            template_policies=[dict(profile=1,lookup_type_id=4925,loader_index=0,module_index=0,flags=10,initialize_mask=2,class_data_mode=1,
                class_data_type_id=4925,class_flags=3,nullable_initializer=0,static_root_cells=1,method_count=2),
                dict(profile=2,lookup_type_id=42,loader_index=2,module_index=4,flags=3,initialize_mask=2,class_data_mode=2,
                class_data_type_id=4484,class_flags=2,nullable_initializer=1,static_root_cells=0,method_count=2)])
        slots=[dict(type_id=100+i,template_index=i,class_root_index=100+i,class_descriptor=f'boom_class{100+i}',type_descriptor=f'boom_t{100+i}',
            class_root_symbol='test_class_roots',static_root_cells=1-i,static_root_symbol='test_static_roots',first_method_uid=300+2*i,method_count=2)for i in range(2)]
        return model,slots,blobs

    def test_bank_policy_name_spans_and_zero_static_relocations(self):
        model,slots,blobs=self.model();asm=B.data_assembly_v4(model,slots,blobs)
        self.assertIn('boom_hidden_class_pool DWORD 050434448h,4,256,2',asm)
        self.assertIn(' DWORD 2,42,2,4,3,2,2,4484\n QWORD 0\n DWORD 2,1,0,2\n QWORD 0',asm)
        self.assertIn(' QWORD OFFSET test_class_roots+808,0\n QWORD 0',asm)
        self.assertIn('hcd_template_name_1 QWORD OFFSET hcd_template_name_units_1',asm)
        self.assertEqual(asm.count(' BYTE 202,254,186,190'),2)

    def test_same_raw_bytes_require_distinct_complete_lookup_name_domain(self):
        model,slots,blobs=self.model();model['template_sha256s'].append(model['template_sha256s'][1]);model['template_internal_names'].append('InjectedInvoker')
        model['template_defined_names'].append('other/Caller$$InjectedInvoker');p=copy.deepcopy(model['template_policies'][1]);p['lookup_type_id']=43;p['loader_index']=3
        model['template_policies'].append(p);slot=copy.deepcopy(slots[1]);slot.update(type_id=102,template_index=2,class_root_index=102,
            class_descriptor='boom_class102',type_descriptor='boom_t102',first_method_uid=304);slots.append(slot);blobs.append(blobs[1])
        self.assertIn(' DWORD 102,2',B.data_assembly_v4(model,slots,blobs))
        model['template_defined_names'][2]=model['template_defined_names'][1];model['template_policies'][2]=copy.deepcopy(model['template_policies'][1])
        with self.assertRaises(ValueError):B.data_assembly_v4(model,slots,blobs)

    def test_policy_and_storage_mutations_are_rejected(self):
        for key,value in [('flags',10),('initialize_mask',3),('loader_index',0),('class_flags',3),('static_root_cells',1),('nullable_initializer',0)]:
            model,slots,blobs=self.model();model['template_policies'][1][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):B.data_assembly_v4(model,slots,blobs)
        model,slots,blobs=self.model();slots[1]['static_root_cells']=1
        with self.assertRaises(ValueError):B.data_assembly_v4(model,slots,blobs)


if __name__=='__main__':unittest.main()
