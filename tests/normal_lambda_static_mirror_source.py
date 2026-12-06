"""Validate real named bootstrap mirrors and byte-identical legacy record output."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
M=load('named_bootstrap_mirror_test',ROOT/'scripts/normal-lambda-static-mirror-runtime-source.py')
artifact=M.C.S.artifact


def run(args):
    inputs=[]
    def pin(ref):
        path=M.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    discovery_ref=artifact(args.discovery);discovery=json.loads(pin(discovery_ref).read_bytes());oldref=artifact(args.namespace);old=json.loads(pin(oldref).read_bytes());prefix=json.loads(pin(old['base_prefix']).read_bytes());legacyref=artifact(args.legacy_source);legacy=json.loads(pin(legacyref).read_bytes());legacy_ns=json.loads(pin(legacy['namespace']).read_bytes())
    passed=[];rejected=[];observations=[]
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected mirror acceptance: '+name)
    with M.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=M.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));authority=sources.summary['class_literals']['index'];pin(authority)
        plans=[]
        for host in(1623,15252):plans.append(next(plan for plan in discovery['contracts']if plan['host']['class_id']==host))
        cid,uid,fid=(old[key]for key in('type_capacity','method_capacity','field_capacity'))
        for p in plans:
            mirror=M.original_mirror(authority,p['host']['class_id']);kwargs=dict(type_id=cid,method_id=uid,field_id=fid,class_file=ROOT/'.boom/static-mirror-test-only'/('unsaved-'+str(cid)+'.class'),host_mirror=mirror)
            g,blob=M.record(sources,p,**kwargs);previous,oldblob=M.S.record(sources,p,**kwargs)
            assert blob==oldblob and {k:v for k,v in g.items()if k!=M.PROVENANCE}==previous
            assert g['class_mirror']['loader']==mirror['loader']==0 and g['class_mirror']['module']==mirror['module']>0 and g['class_mirror']['flags']==2
            M.normal_record(g,blob,cid,uid,fid,mirror_authority=authority)
            reject('legacy_domain_refusal_'+p['host']['name'],lambda g=g,blob=blob:M.S.normal_record(g,blob,cid,uid,fid))
            for label,mutate in(
                ('missing_provenance',lambda bad:bad.pop(M.PROVENANCE)),
                ('wrong_module',lambda bad:bad['class_mirror'].update(module=bad['class_mirror']['module']+1)),
                ('java_base_relabel',lambda bad:bad['class_mirror'].update(flags=3,module=0)),
                ('app_loader_relabel',lambda bad:bad['class_mirror'].update(loader=1)),
                ('forged_canonical_row',lambda bad:bad[M.PROVENANCE]['canonical_original_mirror'].update(module=0)),
                ('wrong_original_host',lambda bad:bad[M.PROVENANCE].update(host_type_id=0)),
            ):
                bad=copy.deepcopy(g);mutate(bad);reject(label+'_'+str(p['host']['class_id']),lambda bad=bad,blob=blob:M.normal_record(bad,blob,cid,uid,fid,mirror_authority=authority))
            reject('missing_authority_'+str(p['host']['class_id']),lambda g=g,blob=blob:M.normal_record(g,blob,cid,uid,fid))
            wrong=copy.deepcopy(authority);wrong['digest']['sha256']='0'*64
            reject('wrong_authority_'+str(p['host']['class_id']),lambda g=g,blob=blob:M.normal_record(g,blob,cid,uid,fid,mirror_authority=wrong))
            observations.append(dict(original_host=p['host'],canonical_mirror=mirror,generated_mirror=g['class_mirror'],Class_bytes_unchanged=True));cid+=1;uid+=3;fid+=len(g['layout']['fields'])
        passed.append('real_java_xml_and_java_rmi_loader_module_flags_retained')
        passed.append('generated_Class_and_legacy_record_complement_byte_equal')
        for g in legacy_ns['new_normal_additions']:
            blob=pin(g['class_file']).read_bytes();cid=g['type_id'];uid=g['methods'][0]['id'];fields=g['layout']['fields'];fid=fields[0]['id']if fields else legacy_ns['old_field_capacity']
            before=M.S.normal_record(g,blob,cid,uid,fid);after=M.normal_record(g,blob,cid,uid,fid,mirror_authority=authority)
            assert(before.name,before.cp,before.fields,before.methods,before.attrs)==(after.name,after.cp,after.fields,after.methods,after.attrs)
        passed.append('all_previous_static_reference_int_float_Class_records_unchanged')
    for path in(__file__,M.__file__,M.S.__file__,M.B.__file__,M.F.__file__):pin(artifact(path))
    for ref in inputs:M.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=passed,rejected=rejected,actual_original_mirrors=observations,legacy_records=len(legacy_ns['new_normal_additions']),normal_record_Source_inverse=M.RECORD_INVERSE,inputs=inputs,inputs_before_after_equal=True,namespace_mutated=False,Class_files_written=False,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),legacy_records=proof['legacy_records'],receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('discovery','namespace','legacy-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
