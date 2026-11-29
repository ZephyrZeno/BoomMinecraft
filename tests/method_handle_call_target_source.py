"""Small parsed-Class source/evidence fixtures for the MHCT data projector.

The fixture contains actual Class/Code bytes and hashes. Its object ownership
map is test evidence, not a claim that these methods were compiled or run.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


API=load('call_target_fixture_API',ROOT/'scripts/method-handle-call-target-source.py')
FRAME=load('call_target_fixture_Class_parser',ROOT/'scripts/verify-batch-frames.py')


def source_fixture():
    """A valid abstract Class with ordinary Code, one native and one abstract declaration."""
    entries=[]
    def utf(text):
        raw=text.encode();entries.append(b'\x01'+struct.pack('>H',len(raw))+raw);return len(entries)
    def cls(name):
        index=utf(name);entries.append(b'\x07'+struct.pack('>H',index));return len(entries)
    name='fixture/CallTarget';this,parent=cls(name),cls('java/lang/Object');code_name=utf('Code')
    declarations=[('ready',9),('pending',9),('absent',9),('bodyOnly',9),('nativeOnly',0x109),('abstractOnly',0x401)]
    descriptor='()Ljava/lang/Object;';methods=[]
    for method_name,access in declarations:
        ni,di=utf(method_name),utf(descriptor)
        if access&0x500:attribute=b'';count=0
        else:
            code=struct.pack('>HHI',1,0,2)+b'\x01\xb0'+b'\0\0\0\0'
            attribute=struct.pack('>HI',code_name,len(code))+code;count=1
        methods.append(struct.pack('>HHHH',access,ni,di,count)+attribute)
    raw=(b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H',len(entries)+1)+b''.join(entries)+
         struct.pack('>HHHHHH',0x421,this,parent,0,0,len(methods))+b''.join(methods)+b'\0\0')
    owner,parsed=FRAME.original_methods(raw)
    assert owner==name and len(parsed)==6
    sha=hashlib.sha256(raw).hexdigest()
    classes=[dict(id=0,name=name,access=0x421,method_ids=list(range(6)),origin=dict(sha256=sha))]
    normal=[];frames=[]
    for uid,m in enumerate(parsed):
        code=m['code'];digest=hashlib.sha256(code[0]).hexdigest() if code else None
        normal.append(dict(method=uid,owner=0,slot=uid,name=m['name'],descriptor=m['descriptor'],
            access=m['access'],modifiers=m['access']&0x1dff,source_sha256=sha,unavailable=False))
        frames.append(dict(id=uid,class_id=0,class_sha256=sha,name=m['name'],descriptor=m['descriptor'],
            access=m['access'],code_sha256=digest,code_length=len(code[0]) if code else 0))
    def selected(uid):
        row=frames[uid]
        return dict(class_id=0,name=row['name'],descriptor=row['descriptor'],code_sha256=row['code_sha256'],source_sha256=sha)
    def function(name,body):return hashlib.sha256((name+' PROC\n'+body+'\n'+name+' ENDP\n').encode()).hexdigest()
    source=dict(selected_methods={'0':selected(0),'3':selected(3)},
        selected_classes=[dict(class_id=0,name=name,access=0x421,source_sha256=sha)],
        selected_function_sha256=dict(boom_m0=function('boom_m0',' jmp boom_m0_body'),
            boom_m0_body=function('boom_m0_body',' xor eax,eax\n ret'),
            boom_m3_body=function('boom_m3_body',' xor eax,eax\n ret')))
    ownership={'boom_m0':[[0,1,0]],'boom_m0_body':[[0,1,8]],
        'boom_m1':[[1,1,0]],'boom_m2':[[0,1,16]],'boom_m3_body':[[0,1,32]]}
    diagnostics=[dict(symbol='boom_m1',kind='unselected_method',id=1,class_id=0,source_sha256=sha,
        method=dict(id=1,name='pending',descriptor=descriptor,code_sha256=frames[1]['code_sha256']))]
    return dict(classes=classes,ranges=[[0,6]],normal_rows=normal,frames=frames,source=source,
        ownership=ownership,diagnostic_rows=diagnostics,diagnostic_objects={1},epoch=17,namespace=23,method_capacity=6)


class CallTargetSourceTests(unittest.TestCase):
    def setUp(self):self.fixture=source_fixture()

    def project(self):return API.project(**self.fixture)

    def test_ready_pending_gaps_and_no_input_mutation(self):
        before=copy.deepcopy(self.fixture);model=self.project()
        self.assertEqual(model['row_counts'],dict(ready=1,pending=1,gap=2))
        self.assertEqual([r[3:] for r in model['rows']],[[1,'boom_m0',None],[2,None,'boom_m1'],[0,None,None],[0,None,None]])
        self.assertEqual(model['excluded_records']['native_or_abstract'],2)
        self.assertEqual(model['selected_Code_gaps'],[[3,'selected_Code_has_no_real_entry_and_body_hash']])
        self.assertEqual(before,self.fixture)

    def test_selected_code_without_both_hashes_stays_gap(self):
        del self.fixture['source']['selected_function_sha256']['boom_m0']
        self.assertEqual(self.project()['rows'][0][3:],[0,None,None])

    def test_unregistered_export_alone_is_not_ready(self):
        self.assertEqual(self.project()['rows'][2][3:],[0,None,None])

    def test_selected_code_without_Class_state_stays_gap(self):
        self.fixture['source']['selected_classes']=[]
        self.assertEqual(self.project()['rows'][0][3:],[0,None,None])

    def test_fake_selected_UID_outside_original_namespace_rejected(self):
        self.fixture['source']['selected_methods']['99']=copy.deepcopy(self.fixture['source']['selected_methods']['0'])
        with self.assertRaisesRegex(ValueError,'MethodUID'):self.project()

    def test_selected_UID_claiming_wrong_original_Class_rejected(self):
        self.fixture['source']['selected_methods']['0']['class_id']=1
        with self.assertRaisesRegex(ValueError,'Class unavailable'):self.project()

    def test_noncanonical_selected_UID_alias_rejected(self):
        self.fixture['source']['selected_methods']['00']=copy.deepcopy(self.fixture['source']['selected_methods']['0'])
        with self.assertRaisesRegex(ValueError,'MethodUID'):self.project()

    def test_selected_entry_in_diagnostic_object_rejected(self):
        self.fixture['ownership']['boom_m0']=[[1,1,8]]
        with self.assertRaisesRegex(ValueError,'diagnostic object'):self.project()

    def test_selected_body_in_diagnostic_object_rejected(self):
        self.fixture['ownership']['boom_m0_body']=[[1,1,8]]
        with self.assertRaisesRegex(ValueError,'diagnostic object'):self.project()

    def test_missing_actual_selected_entry_rejected(self):
        del self.fixture['ownership']['boom_m0']
        with self.assertRaisesRegex(ValueError,'one actual definition'):self.project()

    def test_duplicate_actual_entry_rejected(self):
        self.fixture['ownership']['boom_m0'].append([2,1,0])
        with self.assertRaisesRegex(ValueError,'one actual definition'):self.project()

    def test_duplicate_original_MethodUID_rejected(self):
        self.fixture['normal_rows'].insert(1,copy.deepcopy(self.fixture['normal_rows'][0]))
        with self.assertRaisesRegex(ValueError,'duplicate'):self.project()

    def test_tampered_Class_SHA_rejected(self):
        self.fixture['normal_rows'][0]['source_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Class/declared-slot'):self.project()

    def test_tampered_selected_Code_SHA_rejected(self):
        self.fixture['source']['selected_methods']['0']['code_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Code identity'):self.project()

    def test_tampered_slot_to_UID_rejected(self):
        self.fixture['normal_rows'][0]['slot']=1
        with self.assertRaisesRegex(ValueError,'declared-slot'):self.project()

    def test_pending_needs_actual_diagnostic_owner(self):
        self.fixture['ownership']['boom_m1']=[[0,1,48]]
        self.assertEqual(self.project()['rows'][1][3:],[0,None,None])

    def test_pending_identity_mismatch_rejected(self):
        self.fixture['diagnostic_rows'][0]['method']['id']=2
        with self.assertRaisesRegex(ValueError,'diagnostic original identity'):self.project()

    def test_initializers_are_not_ordinary_rows(self):
        self.fixture['normal_rows'][0]['name']='<init>'
        with self.assertRaisesRegex(ValueError,'Initializers'):self.project()

    def test_renderer_enforces_pointer_state_domain(self):
        model=self.project();model['rows'][0][5]='boom_m0'
        with self.assertRaisesRegex(ValueError,'entry/pending'):API.render(model)

    def test_renderer_enforces_sorted_UIDs(self):
        model=self.project();model['rows'][0:2]=reversed(model['rows'][0:2])
        with self.assertRaisesRegex(ValueError,'sorted'):API.render(model)


if __name__=='__main__':unittest.main()
