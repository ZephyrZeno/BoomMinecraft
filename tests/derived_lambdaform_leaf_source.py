"""Replay the original integer LF contract, complete carrier and ASM producers."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m


F=load('leaf_test_source',ROOT/'scripts/derived-lambdaform-leaf-source.py')
S=load('leaf_test_support',ROOT/'scripts/derived-lambdaform-leaf-support-source.py')
X=load('leaf_test_context',ROOT/'scripts/derived-lambdaform-leaf-context-source.py')


def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    inputs=[];cases=[];rejected=[]
    def pin(ref):
        F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    def ref(path):return F.N.artifact(path)
    def read(path):
        record=path if isinstance(path,dict)else ref(path);return json.loads(pin(record).read_bytes())
    def save(name,value):
        path=out/name;path.write_bytes(value if isinstance(value,bytes)else(json.dumps(value,indent=2)+'\n').encode());return ref(path)
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError)as error:rejected.append(dict(case=name,reason=str(error)))
        else:raise AssertionError('Accepted invalid LF source: '+name)
    nsref=ref(args.namespace);ns=read(nsref);proof=read(ns['definition_source']);prefix=read(ns['base_prefix']);batch,plan=map(Path,(prefix['base']['batch'],prefix['base']['plan']))
    carrierref=ref(args.compiler_slots);carrier=read(carrierref);support=read(args.support_source);code=read(args.code_source)
    assert carrier['namespace']==support['namespace']==code['namespace']==nsref and support['compiler_slots']==code['compiler_slots']==carrierref
    for path in(__file__,F.__file__,F.N.__file__,F.C.__file__,F.A.__file__,F.M.__file__,S.__file__,S.B.__file__,S.H.__file__,X.__file__):pin(ref(path))
    with F.C.S.base_scope(batch,plan):
        sources=F.C.Sources(batch,plan)
        actual=F.qualify(sources,ns['parent'],ns['capture']);assert actual==proof;cases.append('complete original Code, field mapping and ClassData qualification')
        reserved=F.reserve(sources,ns['parent'],ns['old_namespace'],ns['capture'],ns['definition_source'],ns['metadata_context'],capacity=len(ns['slots']));assert reserved==ns;cases.append('complete mixed-ledger namespace replay')
        rendered=S.assembly(sources,ns,carrier,ns['definition_source'],support['source_epoch'],support['namespace_token'],support['root_span']['symbol']);assert rendered.pop('assembly')==pin(support['assembly']).read_text()
        assert all(rendered[k]==support[k]for k in rendered);cases.append('whole ClassData/descriptor/support producer replay')
        source=pin(code['assembly']).read_text();parts=[]
        for slot in carrier['slots']:
            raw=pin(slot['assembly']).read_text();text,inverse=X.project(raw,slot);assert inverse['complete_original_Source_inverse']and inverse['new_external_helpers']==[];parts.append(text)
            assert 'mov eax, DWORD PTR [rax+32]'in text and 'cmp QWORD PTR [r10+16], 0'in text
        assert source.split('.code\n',1)[1]=='\n'.join(parts)+'\nEND\n';cases.append('all original Code plus complete Context-pass replay')
        field=proof['field_binding'];assert(field['storage_bytes'],field['reference'])==(4,False)
        old=read(ns['old_namespace']);assert ns['all_slots'][:-len(ns['slots'])]==old['all_slots']and ns['all_normal_additions']==old['all_normal_additions'];cases.append('all previous hidden and ordinary identities exact')
        request=read(ns['capture'])
        for key,value in [('definition_flags',7),('initialize',0),('offset',1),('length',request['length']-1),('complete_original_arguments_observed',False)]:
            changed=copy.deepcopy(request);changed[key]=value;cref=save('capture-'+key+'.json',changed);reject(key,lambda r=cref:F.qualify(sources,ns['parent'],r))
        changed=copy.deepcopy(request);changed['class_data']['type_id']=4591;cref=save('capture-ClassData-type.json',changed);reject('ClassData type',lambda:F.qualify(sources,ns['parent'],cref))
        blob=pin(request['classfile']).read_bytes();changed=copy.deepcopy(request);changed['classfile']=save('bad-major.class',blob[:6]+b'\x00\x42'+blob[8:]);cref=save('capture-major.json',changed);reject('generated Class version',lambda:F.qualify(sources,ns['parent'],cref))
        changed=copy.deepcopy(request);assert blob.count(b'\x00\x06invoke')==1;changed['classfile']=save('renamed-entry.class',blob.replace(b'\x00\x06invoke',b'\x00\x06reader'));cref=save('capture-renamed.json',changed)
        renamed=F.qualify(sources,ns['parent'],cref);assert renamed['original_entry_program']==proof['original_entry_program'];cases.append('arbitrary ordinary entry name retains original program')
        changes=[('field width',lambda s:s['bindings'][1].update(storage_bytes=8)),('field offset',lambda s:s['bindings'][1].update(offset=40)),('field identity',lambda s:s['bindings'][1].update(field_id=1)),('integer result GC reference',lambda s:s['methods'][0]['reference_maps'][-1].update(operand_values=[0])),('extra polymorphic call',lambda s:s['call_sites'].append({})),('extra ordinary call',lambda s:s['ordinary_static_calls'].append({})),('wrong initializer Code',lambda s:s['methods'][1].update(code_sha256='0'*64)),('wrong result descriptor',lambda s:s['methods'][0].update(descriptor='(Ljava/lang/Object;)Ljava/lang/Object;'))]
        for name,mutate in changes:
            changed=copy.deepcopy(carrier);mutate(changed['slots'][0]);reject(name,lambda value=changed:S.validate(sources,ns,value,ns['definition_source']))
        class Proxy:
            def __init__(self,summary):self.summary=summary
            def __getattr__(self,name):return getattr(sources,name)
        class NonfinalHolder(Proxy):
            def raw(self,cls):
                value=sources.raw(cls)
                if cls['id']==proof['original_field_holder']['id']:value=copy.copy(value);value.access&=~0x10
                return value
        reject('nonfinal holder needs mapped field access',lambda:F.qualify(NonfinalHolder(sources.summary),ns['parent'],ns['capture']))
        for name,key,value in [('reference field','reference',True),('wide field','storage_bytes',8)]:
            mapping=copy.deepcopy(proof['original_field_mapping']);mapping[key]=value;path=out/(name.replace(' ','-')+'.zip')
            with zipfile.ZipFile(path,'w')as archive:archive.writestr('fields.jsonl',json.dumps(mapping)+'\n')
            summary=copy.deepcopy(sources.summary);summary['runtime_metadata']['index']=ref(path);proxy=Proxy(summary);reject(name,lambda value=proxy:F.qualify(value,ns['parent'],ns['capture']))
    for record in inputs:pin(record)
    result=save('verification.json',dict(verified=True,namespace=nsref,compiler_slots=carrierref,accepted_cases=cases,rejected_cases=rejected,reject_count=len(rejected),inputs=inputs,Native_JVM_or_Game_executed=False,full_game_ready=False));print(json.dumps(dict(verified=True,accepted=len(cases),rejected=len(rejected),verification=result)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
