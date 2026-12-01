"""Pure Source tests and optional locked-record replay for final-public REF5."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in HERE.parents if(p/'Cargo.toml').is_file())
sp=importlib.util.spec_from_file_location('tested_original_final_public_assembly',HERE/'normal-lambda-final-public-assembly.py')
F=importlib.util.module_from_spec(sp);sp.loader.exec_module(F)
require=F.check


def artifact(path):
    p=Path(path).resolve(strict=True)
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))


def checked(path,sha):
    ref=artifact(path);require(ref['digest']['sha256']==sha,'Exact explicit Source input SHA256');return ref


def complete_TU(body, cid):
    before = f'boom_lambda_failure_root{cid} QWORD ?\n'
    after = f'boom_lambda_failure_root{cid} QWORD 1 DUP(?)\n'
    require(body.count(before) == 1 and 'boom_lambda_failure_roots LABEL' not in body,
        'One independent own root declaration; no old aggregate label')
    canonical = body.replace(before, after, 1)
    require(canonical.replace(after, before, 1) == body, 'Complete root declaration Source inverse')
    definitions = set(re.findall(r'(?m)^(boom_\w+)(?::|[ \t]+(?:PROC|LABEL|QWORD|DWORD|BYTE|WORD)\b)', canonical))
    references = set(re.findall(r'\bboom_\w+\b', canonical))-definitions
    calls = set(re.findall(r'(?m)^[ \t]*(?:call|jmp)[ \t]+(boom_\w+)\b', canonical))
    exports = set(re.findall(r'(?m)^PUBLIC (boom_\w+)$', canonical))
    require(exports <= definitions, 'Every generated PUBLIC has its own real definition')
    text = 'option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC' if name in calls else 'BYTE')+'\n'
        for name in sorted(references))+canonical+'\nEND\n'
    return text, sorted(exports), {name:('PROC' if name in calls else 'BYTE') for name in sorted(references)}, dict(
        before=before, after=after, complete_formal_body_inverse=True,
        original_formal_body_sha256=hashlib.sha256(body.encode()).hexdigest(),
        canonical_body_sha256=hashlib.sha256(canonical.encode()).hexdigest(),
        declaration_storage_bytes_before_and_after=8, only_changed_body_text_is_equivalent_QWORD_declaration=True)


def negative(rows,name,fn):
    try:fn()
    except (ValueError,KeyError):rows.append(dict(case=name,rejected=True));return
    raise ValueError('Source negative accepted '+name)


def base_tests():
    rows=[];F.eligible(49,1,5,False);rows.append(dict(case='public concrete final original class and ordinary public REF5',passed=True))
    for name,args in [('nonfinal',(33,1,5,False)),('unknown_class',(0,1,5,False)),('nonpublic_class',(48,1,5,False)),
        ('interface_class',(561,1,5,False)),('abstract_class',(1073,1,5,False)),('protected_member',(49,4,5,False)),
        ('private_member',(49,2,5,False)),('static_member',(49,9,5,False)),('abstract_member',(49,1025,5,False)),
        ('native_member',(49,257,5,False)),('REF9',(49,1,9,False)),('REF7',(49,1,7,False)),('interface_tag',(49,1,5,True))]:
        negative(rows,name,lambda a=args:F.eligible(*a))
    for projection in F.PROJECTIONS:
        text=projection['projected_function_Source']
        for e in reversed(projection['edits']):
            at=e['offset'];require(text[at:at+len(e['after'])]==e['after'],'Exact Source inverse edit');text=text[:at]+e['before']+text[at+len(e['after']):]
        require(text==projection['original_function_Source'],'Complete unchanged public renderer function inverse')
    rows.append(dict(case='complete public renderer Source inverse',passed=True))
    return rows


def replay(args,rows):
    refs=[checked(getattr(args,key),getattr(args,key+'_sha256'))for key in('record','source_prefix','owner_proof','expected_assembly')]
    record,prefix,owners=[json.loads(Path(r['path']).read_bytes())for r in refs[:3]]
    owner,=[r for r in owners['targets']if r['UID']==record['contract']['implementation_member']['method']]
    require(owners['verified']and owners['inputs_before_after_equal']and owners['findings']==[],'Locked actual owner proof receipt')
    require(artifact(record['class_file']['path'])==record['class_file'],'Exact generated Class input')
    A=F.SOURCE
    with A.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=A.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));require(sources.base==prefix['base'],'Exact original Source realm')
        binding=F.binding(record,sources,owner)
        for name,key,value in [('direct_body','label',binding['label']+'_body'),('changed_Class_SHA','Class_SHA256','0'*64),
            ('changed_loader','original_loader','application'),('changed_type','class_id',binding['class_id']+1),('nonfinal_binding','class_access',33)]:
            bad=copy.deepcopy(binding);bad[key]=value;negative(rows,name,lambda b=bad:F.check_binding(record,sources,b))
        body,proof=F.body(record,sources,binding)
    text,exports,imports,inverse=complete_TU(body,record['type_id'])
    require(text.encode()==Path(refs[3]['path']).read_bytes(),'Entire generated standalone Source byte-equals the actually compiled Source')
    method=record['methods'][2]['id'];entry=binding['label'];start=text.index(f'boom_m{method}_body PROC FRAME\n');end=text.index(f'boom_m{method}_body ENDP\n',start);sam=text[start:end]
    require(sam.count(' call '+entry+'\n')==1,'One true original normal entry invocation')
    for name,old,new in [('entry_pending',f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method}_exit\n',''),
        ('checked_receiver_pending',f' call boom_object_check\n test rax,rax\n jz lambda_m{method}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{method}_throw\n',f' call boom_object_check\n test rax,rax\n jz lambda_m{method}_throw\n'),
        ('cast_pending',f' call boom_runtime_cast\n cmp DWORD PTR [rbx],0\n jne lambda_m{method}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{method}_throw\n',f' call boom_runtime_cast\n cmp DWORD PTR [rbx],0\n jne lambda_m{method}_throw\n'),
        ('target_pending',f' call {entry}\n cmp DWORD PTR [rbx],0\n jne lambda_m{method}_throw\n cmp QWORD PTR [rbx+16],0\n jne lambda_m{method}_throw\n',f' call {entry}\n cmp DWORD PTR [rbx],0\n jne lambda_m{method}_throw\n'),
        ('null_guard',f' cmp QWORD PTR [rsp+64],0\n jne lambda_m{method}_final_receiver_nonnull\n mov DWORD PTR [rbx],4\n',''),
        ('original_body_call',' call '+entry+'\n',' call '+entry+'_body\n')]:
        require(sam.count(old)==1,'Exact actual emitted negative range');bad=text[:start]+sam.replace(old,new,1)+text[end:]
        negative(rows,name,lambda value=bad:F.validate_SAM(value,method,entry))
    rows.append(dict(case='complete actual Source replay including constructor/factory/data complement',passed=True))
    S=F.SOURCE.C.module('stage-inputs');stage=S.InputStage(refs+[record['class_file'],artifact(__file__),artifact(F.__file__)],source_epoch='final-public-Source-replay:'+refs[0]['digest']['sha256'])
    with stage:direct=stage.canonical_inputs(source_epoch=stage.source_epoch)
    result=dict(verified=True,source_only=True,binding=binding,assembly_SHA256=hashlib.sha256(text.encode()).hexdigest(),exports=exports,imports=imports,
        renderer_proof=proof,TU_root_declaration_inverse=inverse,inputs=direct,inputs_before_after_equal=True,input_stage=stage.observation(),
        Source_renderer_invocations=1,ML_LINK_Native_Guest=False)
    if args.output:
        out=args.output.resolve();require(out.is_relative_to(ROOT/'.boom')and not out.exists()and not out.is_symlink(),'One fresh ignored Source replay output');out.mkdir()
        (out/'normal.asm').write_bytes(text.encode());(out/'replay.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8',newline='\n')
    return result


def main(args):
    cases=base_tests();values=[getattr(args,n)for name in('record','source_prefix','owner_proof','expected_assembly')for n in(name,name+'_sha256')]
    result=None
    if any(values):require(all(values),'Supply all four real path/SHA256 input pairs');result=replay(args,cases)
    else:require(args.output is None,'Output requires the explicit locked Source replay inputs')
    print(json.dumps(dict(verified=True,source_only=True,cases=cases,count=len(cases),actual_Source_replay_performed=result is not None,
        replay_assembly_SHA256=result['assembly_SHA256']if result else None,ML_LINK_Native_Guest=False)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('record','source-prefix','owner-proof','expected-assembly'):
        p.add_argument('--'+name,type=Path);p.add_argument('--'+name+'-sha256')
    p.add_argument('--output',type=Path);main(p.parse_args())
