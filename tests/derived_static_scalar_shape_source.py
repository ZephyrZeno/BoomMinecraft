"""Check floating/category2 source shapes with explicit bytecode fixtures."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('static_scalar_shape_source',ROOT/'scripts/derived-lambdaform-static-key-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)

def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def run(args):
    inputs=[artifact(__file__),artifact(F.__file__)];accepted=[];rejected=[]
    fixtures=[
        ('double_pair','(Ljava/lang/Object;DD)I','2ab800103a0527291905c00012b80018ac',[0,1,3],5,(10,13,16),'(DDLjava/lang/invoke/MemberName;)I',[(7,0x28),(5,3),(6,0x1f)]),
        ('mixed_float_long_double','(Ljava/lang/Object;FJD)I','2ab800103a06232018041906c00012b80018ac',[0,1,2,4],6,(12,15,18),'(FJDLjava/lang/invoke/MemberName;)I',[(6,0x1b),(9,3),(11,5)]),
    ]
    for name,descriptor,hex_,locals_,member,pcs,target,mutations in fixtures:
        raw=bytes.fromhex(hex_);shape=F.entry_shape(descriptor,list(F.C.I.stream(raw)))
        assert shape==dict(argument_count=len(locals_),argument_local_slots=locals_,member_local=member,input_reference_locals=[0],cast_PC=pcs[0],static_PC=pcs[1],return_PC=pcs[2],target_descriptor=target)
        accepted.append(name)
        for index,value in mutations:
            changed=bytearray(raw);assert changed[index]!=value;changed[index]=value
            try:F.entry_shape(descriptor,list(F.C.I.stream(changed)))
            except ValueError:rejected.append(name+':byte'+str(index))
            else:raise AssertionError('Accepted wrong scalar load/local: '+name)
    for ref in inputs:assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,accepted=accepted,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,fixture_source_shapes_only=True,original_Class_or_native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,accepted=len(accepted),rejected=len(rejected),verification=artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
