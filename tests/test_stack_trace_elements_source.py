"""Controlled Classfile/physical-layout contract regression; no JVM execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ste_contract_regression',ROOT/'scripts/stack-trace-elements-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)


def classfile(name,fields,methods,source_file='Example.java'):
    """Small valid Classfile encoder independent of the production parser."""
    entries=[];indices={}
    def cp(tag,value):
        key=tag,value
        if key not in indices:
            indices[key]=len(entries)+1
            entries.append(bytes([tag])+(struct.pack('>H',len(value))+value if tag==1 else struct.pack('>H',value)))
        return indices[key]
    def utf(text):return cp(1,text.encode('utf8'))
    this=cp(7,utf(name));parent=cp(7,utf('java/lang/Object'))
    def attribute(name,body):return struct.pack('>HI',utf(name),len(body))+body
    def attrs(rows):return struct.pack('>H',len(rows))+b''.join(rows)
    field_bytes=[]
    for field in fields:
        field_bytes.append(struct.pack('>HHH',field['access'],utf(field['name']),utf(field['descriptor']))+attrs([]))
    method_bytes=[]
    for method in methods:
        attributes=[]
        if method.get('code')is not None:
            code=method['code'];nested=[]
            if method.get('lines')is not None:
                rows=method['lines'];nested=[attribute('LineNumberTable',struct.pack('>H',len(rows))+b''.join(struct.pack('>HH',*r)for r in rows))]
            attributes=[attribute('Code',struct.pack('>HHI',1,1,len(code))+code+struct.pack('>H',0)+attrs(nested))]
        method_bytes.append(struct.pack('>HHH',method['access'],utf(method['name']),utf(method['descriptor']))+attrs(attributes))
    attributes=[]if source_file is None else[attribute('SourceFile',struct.pack('>H',utf(source_file)))]
    body=struct.pack('>HHHH',0x31,this,parent,0)+struct.pack('>H',len(fields))+b''.join(field_bytes)
    body+=struct.pack('>H',len(methods))+b''.join(method_bytes)+attrs(attributes)
    return struct.pack('>IHHH',0xcafebabe,0,65,len(entries)+1)+b''.join(entries)+body


def record(name,cid,fields,methods,source_file='Example.java'):
    declarations=[dict(name=n,descriptor=d,access=a)for n,d,a in fields]
    blob=classfile(name,declarations,methods,source_file)
    cls=dict(id=cid,name=name,fields=declarations,method_ids=[cid*100+i for i in range(len(methods))],
        origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(blob).hexdigest()))
    refs=[(i,f)for i,f in enumerate(declarations)if f['descriptor']not in ('I','B')]
    scalars=[(i,f)for i,f in enumerate(declarations)if f['descriptor']in ('I','B')]
    physical=[];offset=0
    for i,f in refs+scalars:
        width=4 if f['descriptor']=='I' else 1 if f['descriptor']=='B' else 8
        physical.append(dict(member=dict(owner=cid,index=i,**f),offset=offset,reference=width==8,storage_bytes=width));offset+=width
    layout=dict(class_id=cid,source_sha256=cls['origin']['sha256'],diagnostic=None,
        candidate=dict(payload_bytes=offset,reference_prefix=len(refs),fields=physical))
    return dict(Class=cls,bytes=blob,layout=layout)


def contracts(*,native_access=0x10a,native_code=None,callback_access=1):
    getter=dict(name='getName',descriptor='()Ljava/lang/String;',access=callback_access,code=b'\x01\xb0')
    native=dict(name='initStackTraceElements',descriptor='([Ljava/lang/StackTraceElement;Ljava/lang/Object;I)V',access=native_access,code=native_code)
    fields=[(n,d,0x82 if n=='declaringClassObject'else 2)for n,d,_ in S.FIELDS]+[('format','B',2)]
    return {
        S.OWNER:record(S.OWNER,1,fields,[native]),
        'java/lang/Class':record('java/lang/Class',2,[('module','Ljava/lang/Module;',0x82),('classLoader','Ljava/lang/ClassLoader;',18)],[getter]),
        'java/lang/ClassLoader':record('java/lang/ClassLoader',3,[('name','Ljava/lang/String;',18)],[getter]),
        'java/lang/Module':record('java/lang/Module',4,[('name','Ljava/lang/String;',18),('descriptor','Ljava/lang/module/ModuleDescriptor;',18)],[]),
        'java/lang/module/ModuleDescriptor':record('java/lang/module/ModuleDescriptor',5,[('version','Ljava/lang/module/ModuleDescriptor$Version;',18),('rawVersionString','Ljava/lang/String;',18)],[]),
        'java/lang/module/ModuleDescriptor$Version':record('java/lang/module/ModuleDescriptor$Version',6,[('version','Ljava/lang/String;',18)],[])}


class Contracts(unittest.TestCase):
    def test_native_and_callback_declarations_are_derived(self):
        model=S.project(contracts())
        self.assertEqual((model['native']['uid'],model['native']['class_id'],model['native']['access']),(100,1,0x10a))
        self.assertEqual(model['callbacks']['STE_CLASS_NAME_CALLBACK']['uid'],200)
        self.assertEqual(model['fields']['STE_LINE_NUMBER']['offset'],56)

    def test_source_field_movement_changes_the_binding(self):
        c=contracts();layout=c[S.OWNER]['layout']['candidate']
        for field in layout['fields']:field['offset']+=8
        layout['payload_bytes']+=8;layout['reference_prefix']+=1
        model=S.project(c)
        self.assertEqual(model['fields']['STE_DECLARING_CLASS_OBJECT']['offset'],8)
        self.assertEqual(model['fields']['STE_LINE_NUMBER']['offset'],64)

    def test_rejects_java_body_on_native(self):
        with self.assertRaisesRegex(ValueError,'native declaration'):S.project(contracts(native_code=b'\xb1'))

    def test_rejects_wrong_native_flags(self):
        for access in (0x102,0x109,0xa):
            with self.subTest(access=access),self.assertRaisesRegex(ValueError,'native declaration'):S.project(contracts(native_access=access))

    def test_rejects_static_name_callback(self):
        with self.assertRaisesRegex(ValueError,'instance name callback'):S.project(contracts(callback_access=9))

    def test_rejects_changed_original_bytes(self):
        c=contracts();c[S.OWNER]['bytes']+=b'\0'
        with self.assertRaisesRegex(ValueError,'digest'):S.project(c)

    def test_rejects_generated_protocol_class(self):
        c=contracts();c[S.OWNER]['Class']['origin']['generated']={'kind':'fixture'}
        with self.assertRaisesRegex(ValueError,'bootstrap'):S.project(c)

    def test_rejects_missing_module_contract(self):
        c=contracts();del c['java/lang/Module']
        with self.assertRaisesRegex(ValueError,'Complete'):S.project(c)

    def test_rejects_overlapping_fields_including_format(self):
        c=contracts();c[S.OWNER]['layout']['candidate']['fields'][-1]['offset']=56
        with self.assertRaisesRegex(ValueError,'overlap'):S.project(c)

    def test_rejects_wrong_reference_prefix(self):
        c=contracts();c[S.OWNER]['layout']['candidate']['reference_prefix']=8
        with self.assertRaisesRegex(ValueError,'reference prefix'):S.project(c)

    def test_rejects_stale_layout_source(self):
        c=contracts();c[S.OWNER]['layout']['source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'physical layout'):S.project(c)

    def frame(self,*,native=False,lines=None,source_file='Example.java'):
        m=dict(name='run',descriptor='()V',access=0x10a if native else 9,code=None if native else b'\0'*15+b'\xb1',lines=lines)
        c=record('example/Worker',10,[],[m],source_file)
        trace=dict(id=1000,class_id=10,flags=32 if native else 0,code_length=0 if native else 16)
        return c,trace

    def test_exact_and_in_between_line_numbers_preserve_original_order(self):
        c,t=self.frame(lines=[(12,33),(0,11),(4,20),(4,22)])
        r=S.frame(c['Class'],c['bytes'],1000,t)
        self.assertEqual(r['lines'],[dict(pc=0,line=11),dict(pc=4,line=20),dict(pc=5,line=22),dict(pc=12,line=33)])
        self.assertEqual(r['file_name'],'Example.java')

    def test_normalized_intervals_match_unsorted_original_table_at_every_BCI(self):
        original=[(12,33),(4,20),(0,10),(4,22),(5,25),(0,11)]
        c,t=self.frame(lines=original);r=S.frame(c['Class'],c['bytes'],1000,t)
        def expected(bci):
            best_pc,best_line=0,-1
            for pc,line in original:
                if pc==bci:return line
                if pc<bci and pc>=best_pc:best_pc,best_line=pc,line
            return best_line
        for bci in range(16):
            candidates=[row for row in r['lines']if row['pc']<=bci]
            self.assertEqual(candidates[-1]['line']if candidates else-1,expected(bci))

    def test_native_has_no_code_or_line_table(self):
        c,t=self.frame(native=True)
        r=S.frame(c['Class'],c['bytes'],1000,t)
        self.assertEqual((r['flags'],r['code_length'],r['code_sha256'],r['lines']),(32,0,None,[]))

    def test_source_file_can_be_absent(self):
        c,t=self.frame(source_file=None)
        self.assertIsNone(S.frame(c['Class'],c['bytes'],1000,t)['file_name'])

    def test_rejects_invalid_original_line_BCI(self):
        c,t=self.frame(lines=[(16,5)])
        with self.assertRaisesRegex(ValueError,'LineNumberTable'):S.frame(c['Class'],c['bytes'],1000,t)

    def test_rejects_stale_or_unavailable_trace_rows(self):
        c,t=self.frame()
        for key,value in (('class_id',11),('flags',128),('flags',32),('code_length',15)):
            changed=dict(t,**{key:value})
            with self.subTest(key=key,value=value),self.assertRaisesRegex(ValueError,'Trace row'):S.frame(c['Class'],c['bytes'],1000,changed)

    def test_rejects_different_UID(self):
        c,t=self.frame()
        with self.assertRaisesRegex(ValueError,'UID'):S.frame(c['Class'],c['bytes'],1001,t)

    def test_rejects_repeated_frame_request(self):
        c,t=self.frame()
        with self.assertRaisesRegex(ValueError,'Duplicate requested'):S.frames(c['Class'],c['bytes'],[t,t])

    def test_renderer_rejects_duplicate_IDs(self):
        c,t=self.frame();r=S.frame(c['Class'],c['bytes'],1000,t)
        with self.assertRaisesRegex(ValueError,'Duplicate method'):S.data(S.project(contracts()),[r,r],'boom_t20')

    def test_renderer_rejects_bad_line_order(self):
        c,t=self.frame();r=S.frame(c['Class'],c['bytes'],1000,t)
        r['lines']=[dict(pc=4,line=22),dict(pc=0,line=11)]
        with self.assertRaisesRegex(ValueError,'bounds/order'):S.data(S.project(contracts()),[r],'boom_t20')


if __name__=='__main__':unittest.main()
