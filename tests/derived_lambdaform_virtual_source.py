"""Revalidate actual DMH source, mixed identities, full support and refusal boundaries."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('virtual_Source_full_support',ROOT/'scripts/derived-lambdaform-virtual-support-source.py');F=S.F;C=F.C;K=S.K
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def run(args):
    inputs=[]
    def read(ref):
        assert artifact(ref['path'])==ref,ref['path']
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    def pin(path):
        ref=artifact(path)
        if ref not in inputs:inputs.append(ref)
        return ref
    prep_ref=pin(args.preparation);prep=read(prep_ref);ns_ref=prep['namespace'];ns=read(ns_ref);proof=read(prep['definition_source']);carrier_ref=pin(args.compiler_slots);carrier=read(carrier_ref);support_ref=pin(args.support);support=read(support_ref);old=read(ns['old_namespace']);prefix=read(ns['base_prefix']);out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);accepted=[];rejected=[]
    def reject(name,body):
        try:body()
        except(ValueError,AssertionError):rejected.append(name)
        else:raise AssertionError('Accepted invalid DMH source: '+name)
    def save_request(value):
        p=out/('request-'+str(len(rejected))+'.json');p.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');return artifact(p)
    with C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert F.qualify(sources,ns['parent'],ns['capture'])==proof;accepted.append('complete actual definition arguments and original Code/CP/helpers')
        reserved=F.reserve(sources,ns['parent'],ns['old_namespace'],ns['capture'],ns['definition_source'],ns['metadata_context'],capacity=8);assert reserved==ns and ns['all_slots'][:-8]==old['all_slots']and ns['all_normal_additions']==old['all_normal_additions'];accepted.append('all retained hidden/ordinary identities and eight independent appends')
        result=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol']);assert result['assembly']==F.N.checked(support['assembly']).read_text(encoding='utf8');accepted.append('entire actual ClassData/type/literal support and all eight kind1 keys replay')
        program=proof['original_entry_program'];shape=F.entry_shape(ns['slots'][0]['methods'][0]['descriptor'],program)
        assert all(s['methods'][0]['original_PC_sequence']==[i['pc']for i in program]and s['methods'][1]['original_PC_sequence']==[i['pc']for i in proof['original_initializer_program']]for s in carrier['slots']);accepted.append('all original method PC sequences and integer result maps')
        request=read(ns['capture'])
        for field,value in(('definition_flags',7),('initialize',0),('offset',1),('length',request['length']-1)):
            bad=copy.deepcopy(request);bad[field]=value;ref=save_request(bad);reject(field,lambda ref=ref:F.qualify(sources,ns['parent'],ref))
        for role in('lookup_class','class_data'):
            bad=copy.deepcopy(request);bad[role]['represented_type_id'if role=='lookup_class'else'type_id']=4939;ref=save_request(bad);reject(role,lambda ref=ref:F.qualify(sources,ns['parent'],ref))
        blob=F.N.checked(request['classfile']).read_bytes();raw=F.C.I.Source(blob);code=raw.code(raw.methods[0])['bytes'];assert blob.count(code)==1
        store=program[2];store_offset=store['pc']if 75<=store['opcode']<=78 else store['pc']+1
        store_value=75+(shape['argument_count']+1)%4 if 75<=store['opcode']<=78 else shape['argument_count']-1
        for offset,value in((shape['virtual_PC'],182),(shape['return_PC'],176),(store_offset,store_value),(program[3]['pc'],42)):
            changed=bytearray(code);changed[offset]=value;file=out/('changed-'+str(offset)+'.class');file.write_bytes(blob.replace(code,changed,1));bad=copy.deepcopy(request);bad['classfile']=artifact(file);ref=save_request(bad);reject('changed original opcode '+str(offset),lambda ref=ref:F.qualify(sources,ns['parent'],ref))
        for name,change in[
            ('foreign helper UID',lambda m:next(b for b in m['slots'][0]['bindings']if b['kind']=='NormalStatic'and b['constant']==proof['internal_constant']).update(method_uid=47111)),
            ('missing virtual call',lambda m:m['slots'][0]['call_sites'].clear()),
            ('wrong original PC',lambda m:m['slots'][0]['call_sites'][0]['occurrences'][0].update(PC=8)),
            ('implicit MH receiver',lambda m:m['slots'][0]['call_sites'][0].update(raw_argument_count=shape['argument_count']+1)),
            ('special kind substitution',lambda m:m['slots'][0]['call_sites'][0].update(signature_kind=3)),
            ('ordinary Code0 substitution',lambda m:next(b for b in m['slots'][0]['bindings']if b['kind']=='StaticVirtualSignaturePolymorphic').update(kind='NormalStatic')),
            ('integer rooted as oop',lambda m:next(r for r in m['slots'][0]['methods'][0]['reference_maps']if r['pc']==shape['return_PC']).update(operand_values=[0]))]:
            bad=copy.deepcopy(carrier);change(bad);reject(name,lambda bad=bad:S.validate(sources,ns,bad,ns['definition_source']))
    key=carrier['slots'][0]['call_sites'][0]['key_model']
    for name,value in(('signature_kind',3),('name','linkToSpecial'),('full_return_type_ID',4591),('user_argument_count',key['user_argument_count']+1)):
        bad=copy.deepcopy(key);bad[name]=value;reject('key '+name,lambda bad=bad:K.validate_model(bad))
    for ref in inputs:assert artifact(ref['path'])==ref
    for path in(__file__,S.__file__,F.__file__,F.L.__file__,K.__file__,K.S.__file__,K.H.__file__):pin(path)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,preparation=prep_ref,namespace=ns_ref,compiler_slots=carrier_ref,support=support_ref,accepted=accepted,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_or_Game_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,accepted=len(accepted),rejected=len(rejected),verification=artifact(path))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('preparation','compiler-slots','support','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
