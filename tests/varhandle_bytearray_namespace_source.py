"""Guard preservation of current GET/SET sites during reference-type append."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
V=load('bytearray_namespace_test_API',ROOT/'scripts/varhandle-bytearray-namespace-source.py');A=V.GET.A
def read(r):return json.loads(A.checked(r).read_bytes())
def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom');out.mkdir();sr=A.artifact(args.source);source=read(sr);assert source['verified']and source['GET8_and_SET2_sites_and_all_kernels_exact'];old_get,old_set=map(read,(source['current_GET_model'],source['current_SET_model']));old_bspc,new_bspc=map(read,(source['old_BSPC'],source['models']['BSPC']));ns=read(source['namespace']);inputs=source['inputs'];roles={}
    for r in inputs:
        name=Path(r['path']).name
        if name=='actual.asm':
            text=A.checked(r).read_text(encoding='utf8')
            if 'boom_varhandle_bytearray_get PROC FRAME'in text:roles['old_get_service']=text
            elif 'boom_varhandle_bytearray_set PROC FRAME'in text:roles['old_set_service']=text
            elif 'EXTERN boom_varhandle_bytearray_get:PROC'in text:roles['old_get_sites']=text
            elif 'EXTERN boom_varhandle_bytearray_set:PROC'in text:roles['old_set_sites']=text
    assert set(roles)=={'old_get_sites','old_get_service','old_set_sites','old_set_service'}
    gf=ROOT/'native/providers/varhandle_bytearray_get.asm.inc';sf=ROOT/'native/providers/varhandle_bytearray_set.asm.inc';params=dict(get_model=old_get,set_model=old_set,get_fragment=gf.read_text(encoding='utf8'),set_fragment=sf.read_text(encoding='utf8'),old_bspc=old_bspc,new_bspc=new_bspc,new_namespace=ns,**roles);new_get,new_set,gr,sr_render,proof=V.project(**params);assert json.loads(json.dumps(proof))==source['bytearray_namespace_projection'];actual_get,actual_set=map(read,(source['models']['GET'],source['models']['SET']));V.GET.validate_model(actual_get);V.SET.validate_model(actual_set)
    assert len(actual_get['sites'])==len(old_get['sites'])==8 and len(actual_set['sites'])==len(old_set['sites'])==2 and actual_get['sites']==old_get['sites']and actual_set['sites']==old_set['sites']and actual_get['families']==old_get['families']and actual_set['families']==old_set['families']and actual_set['receiver_GET_model']==actual_get
    units={u['source_kind']:u for u in source['units']};assert A.checked(units['GET']['assembly']).read_text(encoding='utf8')==gr['service']and A.checked(units['SET']['assembly']).read_text(encoding='utf8')==sr_render['service']and gr['sites']==roles['old_get_sites']and sr_render['sites']==roles['old_set_sites'];rejected=[]
    def refuse(label,**changes):
        try:V.project(**dict(params,**changes))
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    for k in roles:refuse('changed '+k,**{k:roles[k]+'\n'})
    bad=copy.deepcopy(old_set);bad['receiver_GET_model']['sites'].pop();refuse('dropped existing GET in SET receiver',set_model=bad)
    bad=copy.deepcopy(old_get);bad['sites'].pop();refuse('dropped current GET site',get_model=bad)
    bad=copy.deepcopy(old_set);bad['sites'].pop();refuse('dropped current SET site',set_model=bad)
    bad=copy.deepcopy(new_bspc);bad['canonical_type_ids']['V']=bad['canonical_type_ids']['I'];refuse('void identity drift',new_bspc=bad)
    bad=copy.deepcopy(new_bspc);bad['canonical_type_ids']['I']+=1;refuse('int identity drift',new_bspc=bad)
    bad=copy.deepcopy(new_bspc);bad['type_capacity']=old_bspc['type_capacity'];refuse('unextended capacity',new_bspc=bad)
    bad=copy.deepcopy(ns);bad['type_capacity']+=1;refuse('different namespace capacity',new_namespace=bad)
    bad=copy.deepcopy(new_bspc);bad['source_epoch']=True;refuse('boolean source epoch',new_bspc=bad)
    bad=copy.deepcopy(new_bspc);bad['namespace_token']=0;refuse('zero namespace token',new_bspc=bad)
    bad=copy.deepcopy(old_bspc);bad['source_epoch']+=1;refuse('different old BSPC identity',old_bspc=bad)
    refs=[sr,source['namespace'],source['models']['GET'],source['models']['SET'],source['models']['BSPC'],source['current_GET_model'],source['current_SET_model'],A.artifact(__file__),A.artifact(V.__file__),A.artifact(gf),A.artifact(sf),*inputs]
    for r in refs:A.checked(r)
    result=dict(verified=True,Source=sr,existing_GET_sites_preserved=8,existing_SET_sites_preserved=2,whole_service_Source_inverse=True,all_dispatch_targets_and_executable_kernels_exact=True,rejected=rejected,inputs=refs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,evidence=A.artifact(path),refusals=len(rejected))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
