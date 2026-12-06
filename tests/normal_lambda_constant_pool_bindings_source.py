"""Check real generated Class constants and preserve all original numeric IDs."""
from pathlib import Path
import argparse,copy,importlib.util,json,types

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('cp_binding_test_API',ROOT/'scripts/normal-lambda-constant-pool-bindings-source.py')
CP=load('cp_binding_test_parser',ROOT/'scripts/normal-constant-pool-source.py')
A=load('cp_binding_test_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    ref=A.artifact(args.source);source=json.loads(A.checked(ref).read_bytes());ns=json.loads(A.checked(source['namespace']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes());facts=[];arrays=[];inputs=[ref,source['namespace'],ns['base_prefix']]
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for g in ns['new_normal_additions']:
            inputs.append(g['class_file']);parsed=CP.parse_class_pool(A.checked(g['class_file']).read_bytes());assert parsed['name']==g['contract']['generated_name']
            for tag,offset,one,two in parsed['entries']:
                if tag!=7:continue
                name=parsed['entries'][one][2];ident,proof=F.resolve(sources,g,name)
                if name.startswith('['):assert sources.lookup(g['origin']['loader'],name)is None;arrays.append(proof)
                elif name==parsed['name']:assert ident==g['type_id']
                else:assert ident==sources.lookup(g['origin']['loader'],name)['id']
                facts.append(dict(owner=g['type_id'],**proof))
        assert arrays and any(r['name']=='[I'for r in arrays)
        rejected=[];sample=ns['new_normal_additions'][0]
        def reject(label,fn):
            try:fn()
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        for name in('', '[V','[Q','[Lmissing/OriginalType;','missing/OriginalType'):
            reject('invalid or missing Class '+name,lambda name=name:F.resolve(sources,sample,name))
        original=arrays[0]['original_type'];fake=types.SimpleNamespace(ty=lambda loader,name:dict(original,kind=1),types=sources.types,summary=sources.summary)
        reject('array cannot become ordinary Class',lambda:F.resolve(fake,sample,original['name']))
        fake=types.SimpleNamespace(ty=lambda loader,name:dict(original,id=999999999),types=sources.types,summary=sources.summary)
        reject('invented array ID',lambda:F.resolve(fake,sample,original['name']))
        inputs.append(sources.summary['runtime_metadata']['index'])
    for path in(__file__,F.__file__,F.C.__file__,CP.__file__,A.__file__):inputs.append(A.artifact(path))
    for value in inputs:A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,passed=['all real generated CP Class constants','ordinary/self resolutions preserve previous IDs','array descriptors use exact original type and loader authority'],rejected=rejected,bindings=facts,array_bindings=arrays,inputs=inputs,inputs_before_after_equal=True,new_type_IDs_allocated=0,Source_only=True,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,bindings=len(facts),arrays=len(arrays),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
