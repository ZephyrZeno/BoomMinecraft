"""Compare indexed host metadata with the frozen reader and original mirrors."""
from pathlib import Path
import argparse,importlib.util,json,zipfile,copy

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

I=load('indexed_members_test_API',ROOT/'scripts/normal-lambda-indexed-members-source.py')
A=load('indexed_members_test_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    handref=A.artifact(args.context);hand=json.loads(A.checked(handref).read_bytes());metadata=json.loads(A.checked(hand['metadata']).read_bytes());units={u['role']:u for u in metadata['units']}
    discoveryref=A.artifact(args.discovery);discovery=json.loads(A.checked(discoveryref).read_bytes());hosts=sorted({p['host']['class_id']for p in discovery['contracts']});assert len(hosts)>3
    refs={key:units[role]['assembly']for key,role in dict(NMTH='normal-Methods-capacity',MHRM='mhn-method-pool-and-original-services',MHCT='mhn-call-target-directory').items()}
    sources={k:A.checked(ref).read_text(encoding='utf8')for k,ref in refs.items()};index=I.Index(sources,hosts[0]);facts=[]
    for host in(hosts[0],hosts[len(hosts)//2],hosts[-1]):assert index.inspect(sources,host)==I.M.inspect_sources(sources,host)
    ns=json.loads(A.checked(hand['namespace']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes());summary=json.loads(A.checked(prefix['base']['batch_summary']).read_bytes());mirrorref=summary['class_literals']['index']
    with zipfile.ZipFile(A.checked(mirrorref))as archive:mirrors={r['type_id']:r for line in archive.open('types.jsonl')if(r:=json.loads(line))['type_id']in hosts}
    assert set(mirrors)==set(hosts)
    for host in hosts:
        result=index.inspect(sources,host);row=result['host_ClassRows64'];mirror=mirrors[host]
        # ClassRows64 holds loader/package; module authority belongs to JCLS.
        assert row[2]==mirror['loader']and result['source_SHA256']==index.baseline['source_SHA256']and result['spans']==index.baseline['spans']
        facts.append(dict(host=host,ClassRows64=row,canonical_JCLS_module=mirror['module'],source_SHA256=result['source_SHA256']))
    rejected=[]
    def reject(label,fn):
        try:fn()
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    for host in(-1,True,index.baseline['class_capacity']):reject('invalid host '+str(host),lambda host=host:index.inspect(sources,host))
    changed=dict(sources,MHRM=sources['MHRM']+'\n');reject('changed catalogue string',lambda:index.inspect(changed,hosts[0]))
    changed=dict(sources);del changed['NMTH'];reject('missing catalogue',lambda:index.inspect(changed,hosts[0]))
    other=copy.copy(index);other.lines=list(index.lines);other.lines[4*hosts[0]+1]=' QWORD 1';reject('changed host pointer shape',lambda:other.inspect(sources,hosts[0]))
    other=copy.copy(index);other.lines=list(index.lines);other.lines[4*hosts[0]]=' DWORD 0,0';reject('truncated original row',lambda:other.inspect(sources,hosts[0]))
    inputs=[A.artifact(__file__),A.artifact(I.__file__),A.artifact(I.M.__file__),handref,hand['metadata'],hand['namespace'],ns['base_prefix'],prefix['base']['batch_summary'],mirrorref,discoveryref,*refs.values()]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=['three complete original inspections equal indexed output','all real host loader identities and complete catalogue dimensions; module authority retained separately','exact original rows and immutable source domain'],rejected=rejected,hosts=len(hosts),facts=facts,inputs=inputs,inputs_before_after_equal=True,Source_only=True,game_instructions_changed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,hosts=len(hosts),groups=3,refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context','discovery','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
