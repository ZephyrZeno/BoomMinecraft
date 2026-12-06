"""Validate embedded original fragments and reject independent COFF corruptions."""
from pathlib import Path
import argparse,copy,importlib.util,json,struct
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

R=load('retained_fragments_test_API',ROOT/'scripts/retained-coff-fragments.py')
A=load('retained_fragments_test_pins',ROOT/'scripts/original-source-delta.py')
E=load('retained_fragments_test_COFF',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')

class Fixture:
    def __init__(self):
        self.sections={i:dict(name=name,size=len(raw),start=1,flags=flags)for i,(name,raw,flags)in enumerate([
            ('.text',b'\x48\xb8'+bytes(8)+b'\xc3',0x60000020),
            ('.data',bytes(16),0xc0000040),
            ('.pdata',struct.pack('<3I',0,11,0),0x40000040),
            ('.xdata',bytes([1,0,0,0]),0x40000040)],1)}
        self.raw={1:b'\x48\xb8'+bytes(8)+b'\xc3',2:bytes(16),3:struct.pack('<3I',0,11,0),4:bytes([1,0,0,0])}
        self.public={'original_function':('original_function',0,1,32,2),'original_data':('original_data',0,2,0,2)}
        self.rels={1:[(2,1,8,('original_external',0,0,0,2))],2:[],
            3:[(0,3,4,('original_function',0,1,32,2)),(4,3,4,('original_function',0,1,32,2)),(8,3,4,('.xdata',0,4,0,3))],4:[]}
    def bytes(self,section,at,length):
        sid=next(i for i,s in self.sections.items()if s is section)
        result=self.raw[sid][at:at+length];assert len(result)==length;return result
    def relocations(self,section):
        return iter(self.rels[next(i for i,s in self.sections.items()if s is section)])

def run(args):
    fixture=Fixture();R.compare(fixture,Fixture(),functions=['original_function'],data={'original_data':16})
    rejected=[]
    def reject(label,change):
        actual=copy.deepcopy(fixture);change(actual)
        try:R.compare(actual,fixture,functions=['original_function'],data={'original_data':16})
        except ValueError:rejected.append(label);return
        raise AssertionError('Accepted '+label)
    def raw(sid,at,value):
        def change(c):c.raw[sid]=c.raw[sid][:at]+value+c.raw[sid][at+len(value):]
        return change
    reject('Code opcode altered',raw(1,0,b'\x90'))
    reject('relocation addend altered',raw(1,2,b'\x01'))
    reject('relocation target altered',lambda c:c.rels[1].__setitem__(0,(2,1,8,('another_external',0,0,0,2))))
    reject('relocation kind altered',lambda c:c.rels[1].__setitem__(0,(2,2,8,('original_external',0,0,0,2))))
    reject('relocation crosses function end',lambda c:c.rels[1].__setitem__(0,(4,1,8,('original_external',0,0,0,2))))
    reject('relocation removed',lambda c:c.rels[1].clear())
    reject('Code permissions altered',lambda c:c.sections[1].update(flags=0xe0000020))
    reject('unwind bytes altered',raw(4,1,b'\x01'))
    reject('unwind handler introduced',raw(4,0,b'\x09'))
    reject('function end altered',raw(3,4,struct.pack('<I',10)))
    reject('missing original public',lambda c:c.public.pop('original_function'))
    reject('data value altered',raw(2,8,b'\x01'))
    reject('data permissions altered',lambda c:c.sections[2].update(flags=0x40000040))
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes())
    assert source['verified']and source['complete_retained_source_fragments_replayed_by_two_assemblies']
    left=source['retained_object'];right=source['replay_pair']['object']
    fragments=source['retained_fragment_comparison']['fragments']
    functions=[r['symbol']for r in fragments if r['kind']=='whole_function']
    data={r['symbol']:r['bytes']for r in fragments if r['kind']=='complete_data_record'}
    actual=E.COFF(A.checked(left));replay=E.COFF(A.checked(right))
    try:
        proof=R.compare(actual,replay,functions=functions,data=data)
        scalar=[]
        for coff in (actual,replay):
            row=coff.public['boom_s26626_0'];section=coff.sections[row[2]]
            assert section['start']==0 and section['flags']&0x80 and row[1]+8<=section['size']
            assert not any(at<row[1]+8 and at+width>row[1]for at,kind,width,target in coff.relocations(section))
            scalar.append(dict(bytes=8,initial_zero=True,flags=section['flags'],symbol_type_storage=row[3:]))
        assert scalar[0]==scalar[1]
    finally:actual.close();replay.close()
    assert proof['functions']==155 and proof['data_records']==331
    inputs=[source_ref,left,right,A.artifact(__file__),A.artifact(R.__file__),A.artifact(A.__file__),A.artifact(E.__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    target=out/'verification.json';target.write_text(json.dumps(dict(verified=True,source=source_ref,
        actual_retained_fragments=proof,retained_scalar_storage_symbol='boom_s26626_0',
        retained_scalar_bytes=8,retained_scalar_BSS=scalar[0],rejected=rejected,inputs=inputs,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,functions=155,Class_records=331,scalar_storage=1,refusals=len(rejected),receipt=A.artifact(target))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
