"""Source-only resource-constructor cohort fixtures and fail-closed checks."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,struct
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('resource_ctor_fixture_API',ROOT/'scripts/original-resource-constructor-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F)
u2=lambda n:struct.pack('>H',n)
u4=lambda n:struct.pack('>I',n)


def class_bytes(name,parent,*,body=b'\x2a\xb7\0\x08\xb1',access=1,descriptor='()V',call_this=False):
    def utf(text):
        data=text.encode('utf8');return b'\x01'+u2(len(data))+data
    pool=[utf(name),b'\x07'+u2(1),utf(parent or 'java/lang/Object'),b'\x07'+u2(3),
          utf('<init>'),utf(descriptor),b'\x0c'+u2(5)+u2(6),
          b'\x0a'+u2(2 if call_this else 4)+u2(7),utf('Code')]
    code=u2(1)+u2(1)+u4(len(body))+body+u2(0)+u2(0)
    method=u2(access)+u2(5)+u2(6)+u2(1)+u2(9)+u4(len(code))+code
    return b'\xca\xfe\xba\xbe'+u2(0)+u2(65)+u2(len(pool)+1)+b''.join(pool)+u2(33)+u2(2)+u2(4 if parent else 0)+u2(0)+u2(0)+u2(1)+method+u2(0)


def fixture(*,body=b'\x2a\xb7\0\x08\xb1',access=1,descriptor='()V',call_this=False,child=True,parent='java/util/ResourceBundle'):
    definitions=[(0,0,'java/lang/Object','', 'bootstrap'),(1,1,'java/util/ResourceBundle','java/lang/Object','bootstrap'),
                 (7,43,'sun/text/resources/Fixture',parent,'bootstrap')]
    if child:definitions.append((9,72,'sun/text/resources/cldr/ext/Fixture_af','sun/text/resources/Fixture','platform'))
    classes=[];blobs={};records=[];stops=[]
    for cid,uid,name,super_,loader in definitions:
        args=dict(body=b'\xb1')if cid==0 else dict(body=body,access=access,descriptor=descriptor,call_this=call_this)if cid==7 else{}
        blob=class_bytes(name,super_,**args);blobs[cid]=blob;raw=F.RAW.Source(blob);code=raw.code(raw.methods[0]);sha=hashlib.sha256(blob).hexdigest();code_sha=hashlib.sha256(code['bytes']).hexdigest()
        origin=dict(loader=loader,source_id=F.MODULES[loader],sha256=sha,java_class_major=65)
        classes.append(dict(id=cid,name=name,superclass=super_ or None,origin=origin,access=33,interfaces=[],method_ids=[uid],fields=[]))
        records.append(dict(method=uid,owner=cid,slot=0,descriptor=raw.methods[0]['descriptor'],source_sha256=sha,code_sha256=code_sha,available=True,target_emitted=True))
        if cid in(7,9):stops.append(dict(UID=uid,symbol='boom_m'+str(uid),Class=cid,slot=0,descriptor=raw.methods[0]['descriptor'],original_Class_SHA256=sha,original_Code_SHA256=code_sha,Java_implementation_supplied=False))
    selection=dict(selected_classes=[dict(class_id=row['id'])for row in classes],selected_methods={'0':{},'1':{}},selected_function_sha256={})
    pending=dict(verified=True,diagnostic_only=True,provided_Java_methods=0,rows=stops)
    return dict(classes=classes,selection=selection,pending=pending,constructors=dict(records=records),blobs=blobs)


def qualify(value):
    return F.qualify(value['classes'],value['selection'],value['pending'],value['constructors'],lambda cls:value['blobs'][cls['id']])


def run():
    cases=[];base=fixture();before=copy.deepcopy(base);result=qualify(base)
    assert [r['UID']for r in result['original_method_roots']]==[43,72]and base==before
    assert result['ordinary_compiler_requests'][1]['class_id']==9 and result['original_method_roots'][1]['loader']=='platform'
    assert result['Source_only']and not result['full_game_ready']and result['new_Java_Code_supplied']==0
    cases += ['bootstrap/platform cohort','parent Code inside cohort','nominal IDs preserved','inputs not mutated','no runtime admission claimed']
    x=fixture();x['selection']['selected_methods']['43']={};assert [r['UID']for r in qualify(x)['original_method_roots']]==[72];cases.append('already selected Code skipped')
    x=fixture();x['constructors']['records']=[r for r in x['constructors']['records']if r['method']!=43];r=qualify(x);assert not r['original_method_roots']and r['deferred_methods']==1;cases.append('outside missing parent pruned')
    for label,args in [('non-simple Code',dict(body=b'\x00\x2a\xb7\0\x08\xb1')),('non-void signature',dict(descriptor='()I')),('argument signature',dict(descriptor='(I)V')),('static declaration',dict(access=9)),('native declaration',dict(access=0x101)),('abstract declaration',dict(access=0x401)),('non-ResourceBundle ancestry',dict(parent='java/lang/Object'))]:
        r=qualify(fixture(child=False,**args));assert r['ready_methods']==0 and r['deferred_methods']==1;cases.append(label)
    mutators=[
        ('duplicate nominal Class',lambda x:x['classes'].append(copy.deepcopy(x['classes'][0]))),
        ('duplicate constructor UID',lambda x:x['constructors']['records'].append(copy.deepcopy(x['constructors']['records'][-1]))),
        ('duplicate pending UID',lambda x:x['pending']['rows'].append(copy.deepcopy(x['pending']['rows'][0]))),
        ('duplicate selected Class',lambda x:x['selection']['selected_classes'].append(copy.deepcopy(x['selection']['selected_classes'][0]))),
        ('unqualified pending model',lambda x:x['pending'].__setitem__('verified',False)),
        ('pending model provides Java',lambda x:x['pending'].__setitem__('provided_Java_methods',1)),
        ('wrong pending symbol',lambda x:x['pending']['rows'][0].__setitem__('symbol','boom_m999')),
        ('wrong pending owner',lambda x:x['pending']['rows'][0].__setitem__('Class',9)),
        ('pending implementation supplied',lambda x:x['pending']['rows'][0].__setitem__('Java_implementation_supplied',True)),
        ('changed Code digest',lambda x:x['pending']['rows'][0].__setitem__('original_Code_SHA256','0'*64)),
        ('changed original Class bytes',lambda x:x['blobs'].__setitem__(7,x['blobs'][7]+b'\0')),
        ('generated origin',lambda x:x['classes'][2]['origin'].__setitem__('generated',True)),
        ('transformed origin',lambda x:x['classes'][2]['origin'].__setitem__('transformed',True)),
        ('wrong original module',lambda x:x['classes'][2]['origin'].__setitem__('source_id','jdk:wrong')),
        ('source superclass differs',lambda x:x['classes'][2].__setitem__('superclass','java/lang/Object')),
        ('source access differs',lambda x:x['classes'][2].__setitem__('access',1)),
        ('wrong declared slot',lambda x:x['constructors']['records'][2].__setitem__('slot',1)),
        ('entry already provided',lambda x:x['selection']['selected_function_sha256'].__setitem__('boom_m43','0'*64)),
        ('body already provided',lambda x:x['selection']['selected_function_sha256'].__setitem__('boom_m43_body','0'*64))]
    for label,mutate in mutators:
        x=fixture();mutate(x)
        try:qualify(x)
        except ValueError:pass
        else:raise AssertionError('Accepted '+label)
        cases.append(label)
    try:qualify(fixture(child=False,call_this=True))
    except ValueError:pass
    else:raise AssertionError('Accepted non-superclass invokespecial')
    cases.append('original CP direct-parent target')
    return dict(verified=True,case_count=len(cases),cases=cases,Source_only=True,actual_game_or_guest_Code_execution=False)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);result=run();(out/'verification.json').write_text(json.dumps(result,indent=2)+'\n','utf8');print(json.dumps(result),flush=True)
