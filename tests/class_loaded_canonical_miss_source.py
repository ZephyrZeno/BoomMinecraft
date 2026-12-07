"""Check unknown-name admission against actual current directory witnesses."""
from pathlib import Path
import argparse,copy,importlib.util,json,struct

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('canonical_loaded_miss_test_API',ROOT/'scripts/class-loaded-canonical-miss-source.py');M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
A=importlib.util.spec_from_file_location('canonical_loaded_miss_test_IO',ROOT/'scripts/original-source-delta.py');IO=importlib.util.module_from_spec(A);A.loader.exec_module(IO)


def run(args):
    source_ref=IO.artifact(args.source);source=json.loads(IO.checked(source_ref).read_bytes());registry_ref=IO.artifact(args.registry);registry=json.loads(IO.checked(registry_ref).read_bytes());ns_ref=registry['namespace'];ns=json.loads(IO.checked(ns_ref).read_bytes())
    assert source['verified']and source['Source_only']and source['namespace']==ns_ref and registry['coverage']==[0,0,0]and not registry['initial_state_seeded']
    for ref in source['inputs']:
        IO.checked(ref)
    refs=registry['outputs']['registry_tables'];tables={k:IO.checked(refs[k]).read_bytes()for k in('type_rows','name_rows','name_units')};dims=dict(type_capacity=ns['type_capacity'],name_capacity=registry['name_capacity'],loader_count=3)
    audit=M.audit_directory(**tables,**dims);rejected=[]
    def refuse(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    refuse('type row omitted',lambda:M.audit_directory(**dict(tables,type_rows=tables['type_rows'][:-16]),**dims))
    refuse('canonical name row omitted',lambda:M.audit_directory(**dict(tables,name_rows=tables['name_rows'][:-16]),**dims))
    bad=bytearray(tables['type_rows']);index=next(i for i,r in enumerate(struct.iter_unpack('<4I',bad))if r[2]==1);struct.pack_into('<I',bad,index*16,dims['name_capacity'])
    refuse('publishable type outside canonical names',lambda:M.audit_directory(**dict(tables,type_rows=bytes(bad)),**dims))
    bad=bytearray(tables['type_rows']);struct.pack_into('<I',bad,4,3)
    refuse('unknown defining loader',lambda:M.audit_directory(**dict(tables,type_rows=bytes(bad)),**dims))
    bad=bytearray(tables['name_rows']);struct.pack_into('<I',bad,0,len(tables['name_units']))
    refuse('name range outside source bytes',lambda:M.audit_directory(**dict(tables,name_rows=bytes(bad)),**dims))
    bad=bytearray(tables['name_rows']);bad[8]^=1
    refuse('name hash differs from complete string',lambda:M.audit_directory(**dict(tables,name_rows=bytes(bad)),**dims))
    bad=bytearray(tables['name_rows']);bad[16:32]=bad[:16]
    refuse('duplicate canonical name',lambda:M.audit_directory(**dict(tables,name_rows=bytes(bad)),**dims))
    before=IO.checked(source['previous_query']).read_text(encoding='utf8');inverse=json.loads(IO.checked(source['source_inverse']).read_bytes());after=IO.checked(source['assembly']).read_text(encoding='utf8');assert after.startswith(inverse['extern_prefix'])and after[len(inverse['extern_prefix']):].replace(inverse['after'],inverse['before'],1)==before
    probe_ref=next(r for r in source['inputs']if r['path'].endswith('probe\\actual.asm'));core_ref=next(r for r in source['inputs']if r['path'].endswith('native\\runtime\\class_loading.asm'));probe=IO.checked(probe_ref).read_text(encoding='utf8');core=IO.checked(core_ref).read_text(encoding='utf8')
    assert M.project(before,probe,core)[0]==after
    refuse('missing complete-name comparison',lambda:M.project(before.replace(' cmp WORD PTR [rcx+rdx*2],r8w',' nop'),probe,core))
    refuse('unrecognized loader converted to empty',lambda:M.project(before.replace(' je clfl_gap\n',' je clfl_zero\n'),probe,core))
    refuse('forged no-check probe',lambda:M.project(before,probe.replace('call AcquireSRWLockShared','xor eax,eax'),core))
    refuse('dirty Context guard pruned',lambda:M.project(before.replace(' cmp QWORD PTR [rbx+16],0',' cmp QWORD PTR [rbx+16],1'),probe,core))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir()
    inputs=[IO.artifact(__file__),IO.artifact(M.__file__),IO.artifact(M.FRAGMENT),source_ref,registry_ref,ns_ref,source['previous_query'],source['assembly'],source['source_inverse'],probe_ref,core_ref,*[refs[k]for k in tables]]
    for r in inputs:IO.checked(r)
    result=dict(verified=True,source=source_ref,registry=registry_ref,directory=audit,rejected=rejected,whole_query_Source_inverse=True,known_names_and_existing_guards_unchanged=True,classpath_absence_or_ClassNotFoundException_not_provided=True,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,actual_graph_admission_pending=True,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,tests=IO.artifact(path),refusals=len(rejected))),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    for name in('source','registry','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
