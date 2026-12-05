"""Check actual new inline signature inventory and complete-source boundaries."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('inline_inventory_source',ROOT/'scripts/derived-inline-signature-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def run(args):
    inputs=[]
    def read(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    nsref=artifact(args.namespace);ns=read(nsref);carrierref=artifact(args.carrier);carrier=read(carrierref);supportref=artifact(args.support);support=read(supportref);bref=artifact(args.bspc);bspc=read(bref);sortref=bspc['type_sort_table'];assert artifact(sortref['path'])==sortref;inputs.append(sortref);sorts=Path(sortref['path']).read_bytes();asmref=support['assembly'];assert artifact(asmref['path'])==asmref;inputs.append(asmref);asm=Path(asmref['path']).read_text(encoding='utf8');model=S.virtual_consumers(ns,carrier,asm,bspc,sorts);assert model['key_count']==8 and all(r['signature_kind']==1 for r in model['consumers']);rejected=[]
    def reject(name,body):
        try:body()
        except(ValueError,AssertionError):rejected.append(name)
        else:raise AssertionError('Accepted invalid inline consumer: '+name)
    for name,change in[
        ('missing site',lambda m:m['slots'][0]['call_sites'].clear()),
        ('wrong raw count profile',lambda m:m.update(profile='lambdaform-mh-static-entry')),
        ('foreign Class identity',lambda m:m['slots'][0]['definition'].update(runtime_type_id=ns['slots'][1]['type_id'])),
        ('special kind',lambda m:m['slots'][0]['call_sites'][0].update(signature_kind=3)),
        ('old mode1 site',lambda m:m['slots'][0]['call_sites'][0].update(mode=1)),
        ('foreign declaration',lambda m:m['slots'][0]['call_sites'][0].update(original_declaration_uid=46749)),
        ('foreign key label',lambda m:m['slots'][0]['call_sites'][0].update(key_symbol='boom_foreign_key')),
        ('foreign caller',lambda m:m['slots'][0]['call_sites'][0].update(caller_type_id=4925)),
        ('wrong original PC',lambda m:m['slots'][0]['call_sites'][0]['occurrences'][0].update(PC=8)),
        ('wrong original Code UID',lambda m:m['slots'][0]['call_sites'][0]['key_model']['original_selected_uses'][0].update(UID=47111)),
        ('wrong original Code digest',lambda m:m['slots'][0]['call_sites'][0]['key_model']['original_selected_uses'][0].update(code_sha256='0'*64))]:
        bad=copy.deepcopy(carrier);change(bad);reject(name,lambda bad=bad:S.virtual_consumers(ns,bad,asm,bspc,sorts))
    row=model['consumers'][0];wrapper=f" lea r8,{row['key_model']['signature_symbol']}\n jmp {S.V.HANDLER}\n";assert asm.count(wrapper)==1
    reject('altered raw argument wrapper',lambda:S.virtual_consumers(ns,carrier,asm.replace(wrapper,' xor edx,edx\n'+wrapper,1),bspc,sorts))
    reject('missing stored packet',lambda:S.virtual_consumers(ns,carrier,asm.replace(row['symbol']+' LABEL BYTE',row['symbol']+'_foreign LABEL BYTE',1),bspc,sorts))
    extra=copy.deepcopy(row['key_model']);extra['label']='boom_extra_wrapper';extra['signature_symbol']=extra['key_symbol']='boom_extra_key';extraasm=S.V.key_assembly([extra]).removeprefix('option casemap:none\n.const\n').removesuffix('END\n')
    reject('unlisted complete packet',lambda:S.virtual_consumers(ns,carrier,asm.replace('END\n',extraasm+'END\n'),bspc,sorts))
    bad=dict(bspc,type_capacity=bspc['type_capacity']-1);reject('stale BSPC capacity',lambda:S.virtual_consumers(ns,carrier,asm,bad,sorts))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    for p in(__file__,S.__file__,S.V.__file__,S.S.__file__,S.R.__file__,S.F.__file__):inputs.append(artifact(p))
    inputs.append(ns['class_file'])
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,key_count=8,rejected=rejected,model=model,namespace=nsref,carrier=carrierref,support=supportref,BSPC=bref,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_or_Game_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,keys=8,rejected=len(rejected),verification=artifact(path))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','carrier','support','bspc','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
