"""Replay real shared-CP GET cohort extension and reject altered typed inputs."""
from pathlib import Path
import argparse,importlib.util,json,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('GET_cohort_test_API',ROOT/'scripts/varhandle-bytearray-get-cohort-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def run(args):
    sr=A.artifact(args.source);source=read(sr);qr=source['cohort_qualification'];proof=read(qr);previous=read(source['previous_GET_model']);current=read(source['current_GET_model']);summary_ref=A.artifact(args.batch_summary);summary=read(summary_ref);selection=read(source['original_cached_frontend_closure']);fragment_ref=next(r for r in source['inputs']if r['path'].replace('\\','/').endswith('/native/providers/varhandle_bytearray_get.asm.inc'));fragment=A.checked(fragment_ref).read_text(encoding='utf8')
    old_sites=A.checked(read(next(r for r in source['inputs']if r['path'].endswith('current-GET-inspection-a.json')))['retained_sites']['assembly']).read_text(encoding='utf8');old_service=A.checked(read(next(r for r in source['inputs']if r['path'].endswith('current-GET-inspection-a.json')))['retained_service']['assembly']).read_text(encoding='utf8')
    caller=proof['caller'];holder=proof['holder'];blob,backing=A.original_class(summary,caller);holder_blob,more=A.original_class(summary,holder);backing+=more;callers=[dict(Class=caller,bytes=blob)]
    parameters=dict(previous=previous,fragment=fragment,old_sites=old_sites,old_service=old_service,callers=callers,holder=holder,holder_blob=holder_blob,selection=selection)
    model,rendered,replay=F.extend(**parameters)
    assert all(current[k]==model[k]for k in('sites','families','symbols','type_capacity','source_epoch','namespace_token','byte_array_type','int_type','BSPC'))
    assert current['actual_parent']==source['actual_parent']and current['namespace']==source['namespace']and current['Source_projection']==replay and all(proof[k]==v for k,v in replay.items())
    units={u['role']:u for u in source['units']};assert A.checked(units['varhandle-bytearray-plain-get-sites']['assembly']).read_text(encoding='utf8')==rendered['sites']and A.checked(units['varhandle-bytearray-plain-get-service']['assembly']).read_text(encoding='utf8')==rendered['service']
    assert len(previous['sites'])==6 and len(current['sites'])==8 and current['sites'][:6]==previous['sites']and current['families']==previous['families'];rejected=[]
    def refuse(label,**changes):
        try:F.extend(**dict(parameters,**changes))
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=bytearray(blob);bad[-1]^=1;refuse('changed original caller bytes',callers=[dict(Class=caller,bytes=bytes(bad))])
    bad=copy.deepcopy(caller);bad['origin']['loader']='application';refuse('foreign caller loader',callers=[dict(Class=bad,bytes=blob)])
    refuse('duplicate caller',callers=callers+callers)
    refuse('different current site Source',old_sites=old_sites+'\n')
    refuse('different current service Source',old_service=old_service+'\n')
    new_UIDs={o['UID']for row in replay['new_original_sites']for o in row['site']['occurrences']};bad=dict(selection,selected_methods={k:v for k,v in selection['selected_methods'].items()if int(k)not in new_UIDs});refuse('no selected original callers',selection=bad)
    bad=dict(selection,selected_methods=dict(selection['selected_methods']));uid=str(replay['new_original_sites'][0]['selected_occurrences'][0]['UID']);bad['selected_methods'][uid]=dict(bad['selected_methods'][uid],code_sha256='0'*64);refuse('different selected Code digest',selection=bad)
    def reject_model(label,model):
        try:F.render(model,fragment)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(current);bad['sites'][-1]['label']=bad['sites'][0]['label'];reject_model('duplicate CP label',bad)
    bad=copy.deepcopy(current);bad['sites'][-1]['result_type']=previous['int_type'];reject_model('wrong J result type',bad)
    bad=copy.deepcopy(current);bad['sites'][-1]['callsite_descriptor']='([BI)I';reject_model('changed source descriptor',bad)
    bad=copy.deepcopy(current);bad['sites'][-1]['operation']='set';reject_model('new access mode',bad)
    bad=copy.deepcopy(current);bad['sites'][-1]['argv_slots']=4;reject_model('different argv width',bad)
    bad=copy.deepcopy(current);bad['families'][0]['width_bytes']=8;reject_model('changed original family width',bad)
    bad=copy.deepcopy(current);bad['source_epoch']=True;reject_model('non-integer namespace epoch',bad)
    try:F.OLD.validate_model(current)
    except ValueError:rejected.append('preserved six-site validator still rejects cohorts')
    else:raise AssertionError('Preserved validator was broadened')
    retirement=read(source['retirement']);Z=load('GET_cohort_test_retirement',ROOT/'scripts/original-diagnostic-retirement-source.py');old=A.checked(retirement['previous']['assembly']).read_text(encoding='utf8');candidate=A.checked(retirement['assembly']).read_text(encoding='utf8');assert Z.restore(candidate,retirement)==old and {r['symbol']for r in retirement['retired']}=={r['site']['label']for r in replay['new_original_sites']}
    inputs=[sr,qr,source['previous_GET_model'],source['current_GET_model'],summary_ref,source['original_cached_frontend_closure'],fragment_ref,source['retirement'],retirement['previous']['assembly'],retirement['assembly'],*[u['assembly']for u in source['units']],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.OLD.__file__),A.artifact(Z.__file__),*backing]
    for r in inputs:A.checked(r)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,Source=sr,whole_extension_replayed=True,old_six_site_records_and_offsets_exact=True,all_original_getter_families_exact=True,complete_diagnostic_retirement_inverse=True,new_sites=[r['site']['label']for r in replay['new_original_sites']],new_selected_occurrences=sum(len(r['selected_occurrences'])for r in replay['new_original_sites']),new_all_original_occurrences=sum(len(r['site']['occurrences'])for r in replay['new_original_sites']),rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),sites=len(current['sites']),refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('source','batch-summary','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
