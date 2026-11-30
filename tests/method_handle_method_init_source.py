"""Small parsed-Class contracts for Method init; no Java/native execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('method_init_source_API', ROOT/'scripts/method-handle-method-init-source.py')
API = importlib.util.module_from_spec(spec); spec.loader.exec_module(API)


def original_class(name, fields=(), methods=()):
    cp = []
    def utf(text):
        value = text.encode(); cp.append(b'\x01'+struct.pack('>H',len(value))+value); return len(cp)
    def cls(text):
        index = utf(text); cp.append(b'\x07'+struct.pack('>H',index)); return len(cp)
    this, parent = cls(name), cls('java/lang/Object')
    field_bytes = []
    for field, descriptor, access in fields:
        field_bytes.append(struct.pack('>4H',access,utf(field),utf(descriptor),0))
    method_bytes = []
    for method, descriptor, access, polymorphic in methods:
        ni, di = utf(method), utf(descriptor); attrs = []
        if polymorphic:
            ai = utf('RuntimeVisibleAnnotations')
            annotation = struct.pack('>3H',1,utf('Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'),0)
            attrs.append(struct.pack('>HI',ai,len(annotation))+annotation)
        if not access & 0x500:
            code = struct.pack('>HHI',0,0,1)+b'\xb1'+b'\0\0\0\0'
            attrs.append(struct.pack('>HI',utf('Code'),len(code))+code)
        method_bytes.append(struct.pack('>4H',access,ni,di,len(attrs))+b''.join(attrs))
    return (b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H',len(cp)+1)+b''.join(cp)+
        struct.pack('>6H',0x21,this,parent,0,len(field_bytes),0)[:-2]+b''.join(field_bytes)+
        struct.pack('>H',len(method_bytes))+b''.join(method_bytes)+b'\0\0')


def fixture():
    declarations = [('clazz','Ljava/lang/Class;',18),('slot','I',18),('modifiers','I',18),
                    ('root','Ljava/lang/reflect/Method;',2)]
    specs = [
        ('java/lang/reflect/Method',declarations,[('copy','()V',1,False)]),
        ('java/lang/invoke/MemberName',[],[]),
        ('java/lang/invoke/ResolvedMethodName',[],[]),
        ('java/lang/invoke/MethodHandle',[],[('invokeExact','([Ljava/lang/Object;)Ljava/lang/Object;',0x191,True),
            ('linkToStatic','([Ljava/lang/Object;)Ljava/lang/Object;',0x188,True)]),
        ('java/lang/invoke/VarHandle',[],[('get','([Ljava/lang/Object;)Ljava/lang/Object;',0x191,True)])]
    classes = []; class_files = {}; uid = 0
    for cid, (name, fields, methods) in enumerate(specs):
        raw = original_class(name,fields,methods); class_files[cid] = raw
        classes.append(dict(id=cid,name=name,access=0x21,fields=[dict(name=n,descriptor=d,access=a)for n,d,a in fields],
            method_ids=list(range(uid,uid+len(methods))),origin=dict(loader='bootstrap',source_id='jdk:java.base',
                sha256=hashlib.sha256(raw).hexdigest())))
        uid += len(methods)
    layout_fields = []; records = []
    for slot, (name, descriptor, access) in enumerate(declarations):
        reference = descriptor != 'I'; width = 8 if reference else 4
        offset = {'clazz':24,'slot':120,'modifiers':124,'root':112}[name]
        layout_fields.append(dict(member=dict(owner=0,index=slot,name=name,descriptor=descriptor,access=access),
                                  offset=offset,storage_bytes=width,reference=reference))
        records.append(dict(id=100+slot,class_id=0,class_sha256=classes[0]['origin']['sha256'],field_index=slot,
            name=name,descriptor=descriptor,access=access,storage_bytes=width,reference=reference,address_map=100+slot))
    return dict(classes=classes,class_files=class_files,
        method_layout={'class':0,'payload_bytes':130,'reference_prefix':15,'fields':layout_fields},
        original_fields=records,type_capacity=32,method_capacity=64,source_epoch=17,namespace_token=23)


class MethodInitSourceTests(unittest.TestCase):
    def setUp(self): self.f = fixture()
    def project(self): return API.project(**self.f)
    def test_original_parsed_declarations_and_primitive_offsets(self):
        model=self.project();self.assertEqual(model['fields']['slot']['offset'],120)
        self.assertEqual(model['fields']['modifiers']['width'],4)
        self.assertEqual(model['fields']['clazz']['reference'],True)
        self.assertFalse(model['target_holder_initialized']);self.assertEqual(model['new_oop_roots'],[])
    def test_sigpoly_native_declarations_stay_unresolved(self):
        model=self.project();self.assertEqual(model['signature_polymorphic_UIDs'],[1,2,3])
        self.assertTrue(all(r['access']&0x180==0x180 for r in model['signature_polymorphic_declarations']))
    def test_pure_project_leaves_inputs_intact(self):
        before=copy.deepcopy(self.f);self.project();self.assertEqual(self.f,before)
    def test_duplicate_Class_ID_rejected(self):
        self.f['classes'][1]['id']=0
        with self.assertRaisesRegex(ValueError,'unique'):self.project()
    def test_original_Class_SHA_change_rejected(self):
        self.f['class_files'][0]+=b'\0'
        with self.assertRaisesRegex(ValueError,'SHA'):self.project()
    def test_cross_loader_or_generated_core_rejected(self):
        self.f['classes'][0]['origin']['loader']='application'
        with self.assertRaisesRegex(ValueError,'bootstrap'):self.project()
    def test_Class_access_change_rejected(self):
        self.f['classes'][0]['access']|=16
        with self.assertRaisesRegex(ValueError,'access'):self.project()
    def test_duplicate_original_Method_UID_rejected(self):
        self.f['classes'][4]['method_ids']=[1]
        with self.assertRaisesRegex(ValueError,'Method UID'):self.project()
    def test_original_field_declaration_change_rejected(self):
        self.f['classes'][0]['fields'][1]['descriptor']='J'
        with self.assertRaisesRegex(ValueError,'field declarations'):self.project()
    def test_missing_Field64_source_rejected(self):
        self.f['original_fields'].pop()
        with self.assertRaisesRegex(ValueError,'Field64'):self.project()
    def test_duplicate_Field64_ID_rejected(self):
        self.f['original_fields'][1]['id']=100
        with self.assertRaisesRegex(ValueError,'Duplicate.*Field64'):self.project()
    def test_Field64_Class_SHA_change_rejected(self):
        self.f['original_fields'][1]['class_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'field source'):self.project()
    def test_scalar_cannot_be_an_oop(self):
        self.f['method_layout']['fields'][1]['reference']=True
        with self.assertRaisesRegex(ValueError,'width/ref'):self.project()
    def test_scalar_cannot_overlap_reference_prefix(self):
        self.f['method_layout']['fields'][1]['offset']=32
        with self.assertRaisesRegex(ValueError,'GC prefix'):self.project()
    def test_reference_cannot_escape_GC_prefix(self):
        self.f['method_layout']['fields'][0]['offset']=120
        with self.assertRaisesRegex(ValueError,'GC prefix'):self.project()
    def test_missing_FMAP_rejected(self):
        self.f['original_fields'][0]['address_map']=None
        with self.assertRaisesRegex(ValueError,'FMAP'):self.project()
    def test_nonzero_original_RMN_fields_rejected(self):
        c=self.f['classes'][2];raw=original_class(c['name'],[('fake','J',0)])
        c['fields']=[dict(name='fake',descriptor='J',access=0)];c['origin']['sha256']=hashlib.sha256(raw).hexdigest()
        self.f['class_files'][2]=raw
        with self.assertRaisesRegex(ValueError,'zero-field'):self.project()
    def test_epoch_and_capacity_must_be_explicit(self):
        self.f['source_epoch']=0
        with self.assertRaisesRegex(ValueError,'epoch'):self.project()
    def test_ROM_uses_original_Method_offsets_and_sorted_source_UIDs(self):
        model=self.project();rom=API.render_rom(model).decode()
        self.assertIn(' DWORD 24,120,124,112,0,0\n',rom)
        self.assertIn(' DWORD 1,2,3\n',rom)
        self.assertNotIn('Constructor',rom)
    def test_ROM_unknown_abi_or_duplicate_UID_rejected(self):
        model=self.project();model['signature_polymorphic_UIDs']=[1,1]
        with self.assertRaisesRegex(ValueError,'UID list'):API.render_rom(model)
    def test_runtime_retains_old_helpers_by_exact_source_inverse(self):
        model=self.project();source,facts=API.render_runtime(model)
        self.assertEqual(len(facts['shared_helpers']),3)
        self.assertTrue(all(r['exact_source_inverse']for r in facts['shared_helpers']))
        self.assertIn('jmp boom_mhn_constructor_init_external',source)
        self.assertIn('call boom_mhn_method_owner_intern',source)
        self.assertNotIn('call boom_mhn_virtual_owner_intern',source)


if __name__=='__main__':unittest.main()
