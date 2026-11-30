"""Generic Object/I-to-Object MH source checks; no native or Java execution."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def run(args):
    spec=importlib.util.spec_from_file_location('mixed_MH_source',args.api);api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api)
    ns=json.loads(args.namespace.read_bytes());model=json.loads(args.compiler_model.read_bytes())
    text=api.definition_assembly_mh_mixed(ns,model,args.epoch,args.token,args.root_symbol);cases=[]
    for slot in model['slots']:
        tid=slot['definition']['runtime_type_id'];site,=slot['call_sites']
        invoke,=[m for m in slot['methods']if m['name']=='invoke']
        if invoke['reference_maps'][0]['local_slots']!=[0]:raise ValueError('I local must not become a GC root')
        call,=[r for r in invoke['reference_maps']if r['pc']==21]
        if call['operand_values']!=[0,1]:raise ValueError('Only original MH and Object arguments are roots')
        if site['user_parameter_type_ids']!=[4591,109940]or site['raw_argument_count']!=3 or site['return_type_id']!=4591:
            raise ValueError('Actual mixed-I source signature differs')
        if f"boom_derived_sigpoly_types_{tid}_{site['constant']} DWORD 4591,109940\n"not in text:
            raise ValueError('Exact I was erased in Site64')
        fields=[b for b in slot['bindings']if b['kind']=='InstanceField']
        if {(b['holder'],b['field_id'],b['offset'])for b in fields}!={(4876,28439,32),(4876,28440,40)}:
            raise ValueError('Species_LL original fields were replaced by another shape')
        cases.append(dict(case='actual_Object_I_to_Object_'+str(tid),verified=True))
    def rejected(name,mutate):
        clone=copy.deepcopy(model);mutate(clone['slots'][0])
        try:api.definition_assembly_mh_mixed(ns,clone,args.epoch,args.token,args.root_symbol)
        except(ValueError,KeyError):cases.append(dict(case=name,verified=True,rejected=True));return
        raise ValueError('Invalid mixed source accepted: '+name)
    rejected('I_erased_to_Object',lambda s:s['call_sites'][0]['user_parameter_type_ids'].__setitem__(1,4591))
    rejected('reference_result_as_I',lambda s:s['call_sites'][0].update(return_type_id=109940))
    rejected('reference_result_as_void',lambda s:s['call_sites'][0].update(return_type_id=109944))
    rejected('mode1_substitution',lambda s:s['call_sites'][0].update(mode=1))
    rejected('static_opcode_substitution',lambda s:s['call_sites'][0].update(source_opcode=184))
    rejected('lost_implicit_MH',lambda s:s['call_sites'][0].update(raw_argument_count=2))
    rejected('extra_implicit_receiver',lambda s:s['call_sites'][0].update(raw_argument_count=4))
    rejected('Code0_as_ordinary_target',lambda s:s['bindings'][0].update(kind='NormalVirtual'))
    rejected('missing_original_call_site',lambda s:s.update(call_sites=[]))
    try:api.definition_assembly(ns,model,args.epoch,args.token,args.root_symbol)
    except ValueError:cases.append(dict(case='old_reference_only_profile_stays_closed',verified=True,rejected=True))
    else:raise ValueError('Legacy MH reference-only profile was widened implicitly')
    for descriptor in('(Ljava/lang/Object;II)Ljava/lang/Object;','(ILjava/lang/Object;)Ljava/lang/Object;','(I)Ljava/lang/Object;'):
        ids=api._mh_mixed_descriptor(descriptor)
        if 109940 not in ids:raise ValueError('Generic precise-I descriptor lost its scalar')
        cases.append(dict(case='generic_'+descriptor,verified=True))
    for descriptor in['(Ljava/lang/Object;'+scalar+')Ljava/lang/Object;'for scalar in('Z','B','C','S','J','F','D')]+[
        '(Ljava/lang/Object;I)V','(Ljava/lang/Object;I)I','(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)Ljava/lang/Object;',
        '('+'I'*32+')Ljava/lang/Object;']:
        try:api._mh_mixed_descriptor(descriptor)
        except ValueError:cases.append(dict(case='unsupported_'+descriptor,verified=True,rejected=True));continue
        raise ValueError('Unimplemented scalar/return/raw-count source admitted')
    return text,cases
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--api',type=Path,default=ROOT/'scripts/derived-hidden-support-source.py')
    for key in('namespace','compiler-model','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--epoch',type=int,required=True);p.add_argument('--token',type=int,required=True);p.add_argument('--root-symbol',required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    inputs=[artifact(q)for q in(__file__,a.api,a.namespace,a.compiler_model)]
    text,cases=run(a);assert inputs==[artifact(r['path'])for r in inputs]
    asm=a.output/'definition-data.asm';asm.write_text(text,encoding='utf8',newline='\n')
    result=dict(verified=True,case_count=len(cases),cases=cases,assembly=artifact(asm),inputs=inputs,inputs_before_after_equal=True,
        scope='Source/type maps only; no raw Java target/native callback executed',ML64_or_Guest=False)
    proof=a.output/'verification.json';proof.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8',newline='\n');print(json.dumps(artifact(proof)),flush=True)
