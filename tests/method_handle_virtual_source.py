"""Small original-Class metadata fixtures, not Java/native execution claims."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


HERE=Path(__file__).resolve().parent
PAYLOAD=HERE.parent
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


API=load('virtual_identity_fixture_API',PAYLOAD/'scripts/method-handle-virtual-source.py')
FRAME=load('virtual_identity_original_Class_parser',ROOT/'scripts/verify-batch-frames.py')


def parsed_class(name,access,declarations):
    cp=[]
    def utf(text):
        raw=text.encode();cp.append(b'\x01'+struct.pack('>H',len(raw))+raw);return len(cp)
    def cls(text):
        index=utf(text);cp.append(b'\x07'+struct.pack('>H',index));return len(cp)
    this,parent=cls(name),cls('java/lang/Object');code_name=utf('Code');methods=[]
    for method_name,flags in declarations:
        ni,di=utf(method_name),utf('()V')
        if flags&0x500:attrs=b'';count=0
        else:
            code=struct.pack('>HHI',0,0 if flags&8 else 1,1)+b'\xb1'+b'\0\0\0\0'
            attrs=struct.pack('>HI',code_name,len(code))+code;count=1
        methods.append(struct.pack('>HHHH',flags,ni,di,count)+attrs)
    raw=(b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H',len(cp)+1)+b''.join(cp)+
        struct.pack('>HHHHHH',access,this,parent,0,0,len(methods))+b''.join(methods)+b'\0\0')
    owner,rows=FRAME.original_methods(raw);assert owner==name
    return raw,rows


def fixture():
    specs=[('fixture/ZBase',0x421,[('abstractTarget',0x401),('privateTarget',2),('finalTarget',0x11),
        ('staticTarget',9),('nativeTarget',0x101)]),
        ('fixture/AFinal',0x31,[('normalInFinalClass',1)]),
        ('fixture/Interface',0x601,[('interfaceTarget',0x401)])]
    classes=[];facts=[];ranges=[];normal=[];uid=0
    for cid,(name,access,declarations) in enumerate(specs):
        raw,methods=parsed_class(name,access,declarations);sha=hashlib.sha256(raw).hexdigest()
        classes.append(dict(id=cid,name=name,access=access,method_ids=list(range(uid,uid+len(methods))),
            origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=sha)))
        facts.append(dict(access=access,status=1));ranges.append([uid,len(methods)])
        for slot,method in enumerate(methods):
            normal.append(dict(method=uid,owner=cid,slot=slot,name=method['name'],descriptor=method['descriptor'],
                access=method['access'],modifiers=method['access']&0x1dff,unavailable=False,source_sha256=sha))
            uid+=1
    return dict(classes=classes,class_records=facts,method_ranges=ranges,normal_rows=normal,
        method_facts=[0]*uid,method_capacity=uid,source_epoch=17,namespace_token=23)


class VirtualSourceTests(unittest.TestCase):
    def setUp(self):self.f=fixture()
    def project(self):return API.project(**self.f)
    def test_abstract_and_native_metadata_do_not_require_Code_or_entry(self):
        model=self.project();self.assertEqual(model['rows'][0][3]>>24,5)
        self.assertEqual(model['rows'][4][3]>>24,5)
        self.assertEqual(model['counts']['abstract'],1);self.assertEqual(model['counts']['native'],1)
        self.assertFalse(model['Code_or_target_availability_required'])
    def test_private_final_and_final_declaring_Class_direct(self):
        model=self.project()
        for uid in (1,2,5):self.assertEqual(model['rows'][uid][3:] ,[(7<<24)|0x10000|self.f['normal_rows'][uid]['modifiers'],-2,1])
    def test_interface_and_static_not_supported(self):
        model=self.project()
        for uid in (3,6):
            self.assertEqual(model['rows'][uid][3:],[0,0,0])
            with self.assertRaisesRegex(ValueError,'Unsupported'):API.query(model,uid)
    def test_CallerSensitive_fact_exact_not_modifier(self):
        self.f['method_facts'][0]=1
        self.assertEqual(self.project()['rows'][0][3],0x05110401)
    def test_unavailable_signature_preserved_as_metadata_only(self):
        self.f['normal_rows'][0]['unavailable']=True
        self.assertEqual(self.project()['counts']['unavailable_signature'],1)
    def test_unsupported_original_class_stays_unsupported(self):
        self.f['class_records'][0]['status']=0
        model=self.project();self.assertTrue(all(row[5]==0 for row in model['rows'][:5]))
    def test_selector_order_is_declaration_key_not_UID_or_input_order(self):
        # Native name sorts after abstract name; reversing original row order
        # changes only NMTH ordinal evidence, not the logical identity numbering.
        self.f['normal_rows'][0]['name']='zTarget';self.f['normal_rows'][4]['name']='aTarget'
        first=self.project();self.assertEqual(first['rows'][4][4],0);self.assertEqual(first['rows'][0][4],1)
        self.f['normal_rows'].reverse();second=self.project()
        self.assertEqual(first['rows'],second['rows'])
        self.assertNotEqual(first['selectors'],second['selectors'])
    def test_input_metadata_not_mutated(self):
        old=copy.deepcopy(self.f);self.project();self.assertEqual(old,self.f)
    def test_duplicate_original_UID_rejected(self):
        self.f['normal_rows'].append(copy.deepcopy(self.f['normal_rows'][0]))
        with self.assertRaisesRegex(ValueError,'Duplicate'):self.project()
    def test_forged_Class_SHA_rejected(self):
        self.f['normal_rows'][0]['source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'SHA'):self.project()
    def test_wrong_declared_slot_rejected(self):
        self.f['normal_rows'][0]['slot']=1
        with self.assertRaisesRegex(ValueError,'slot'):self.project()
    def test_wrong_original_range_rejected(self):
        self.f['method_ranges'][0][0]=1
        with self.assertRaisesRegex(ValueError,'ClassMethodRange'):self.project()
    def test_Class_access_tamper_rejected(self):
        self.f['classes'][0]['access']|=16
        with self.assertRaisesRegex(ValueError,'Class access'):self.project()
    def test_duplicate_loader_Class_identity_rejected(self):
        self.f['classes'][1]['name']=self.f['classes'][0]['name']
        with self.assertRaisesRegex(ValueError,'loader/Class'):self.project()
    def test_method_modifiers_outside_recognized_mask_rejected(self):
        self.f['normal_rows'][0]['modifiers']|=0x2000
        with self.assertRaisesRegex(ValueError,'modifiers'):self.project()
    def test_incomplete_callerSensitive_evidence_rejected(self):
        self.f['method_facts'].pop()
        with self.assertRaisesRegex(ValueError,'CallerSensitive'):self.project()
    def test_unknown_callerSensitive_fact_rejected(self):
        self.f['method_facts'][0]=2
        with self.assertRaisesRegex(ValueError,'CallerSensitive'):self.project()
    def test_duplicate_selector_declaration_key_rejected(self):
        self.f['normal_rows'][4]['name']=self.f['normal_rows'][0]['name']
        with self.assertRaisesRegex(ValueError,'selector identity'):self.project()
    def test_query_checks_declaring_Class_slot_and_NMTH_ordinal(self):
        model=self.project();API.query(model,0,holder=0,slot=0,normal_ordinal=0)
        for args in (dict(holder=1),dict(slot=1),dict(normal_ordinal=4)):
            with self.assertRaises(ValueError):API.query(model,0,**args)
    def test_query_rejects_corrupt_selector_inverse(self):
        model=self.project();index=model['rows'][0][4];model['selectors'][index][0]=5
        with self.assertRaisesRegex(ValueError,'inverse'):API.query(model,0)
    def test_wrong_epoch_or_namespace_domain_rejected(self):
        for key in ('source_epoch','namespace_token'):
            f=copy.deepcopy(self.f);f[key]=0
            with self.assertRaisesRegex(ValueError,'epoch and namespace'):API.project(**f)
    def test_render_is_readonly_and_has_no_callable_target_pointer(self):
        text,imports=API.render(self.project())
        self.assertNotIn('.code',text);self.assertNotIn('PROC',text);self.assertNotIn('OFFSET boom_m0',text)
        self.assertEqual(imports,['boom_mhn_method_pool','boom_normal_method_pool'])


if __name__=='__main__':unittest.main(verbosity=2)
