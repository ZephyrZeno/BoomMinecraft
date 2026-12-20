"""Qualify selected original StringConcatFactory data from Class and cached ASM."""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


A=load('original_concat_delta','original-source-delta.py')
V=load('original_concat_recipe','verify-batch-concat.py')
B=load('original_concat_cache','batch-source.py')
C=load('original_concat_Class','normal-lambda-source.py')
require=A.require


def project(sources,current,delta):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Checked original Source delta required')
    additions=delta['source_map_additions'];wanted=additions['selected_concat_data_sha256']
    require(wanted and set(wanted)==set(additions['selected_String_concat_sites']),
            'Exact nonempty newly selected concat-site/data cohort required')
    summary=sources.summary;contract=summary['string_concat'];bootstrap=contract['bootstrap']
    require((contract['abi'],contract['context_bytes'],contract['pool_bytes'])==(1,32,80) and
            contract['source_layout']==summary['string_literals']['source_layout'], 'Original concat ABI/String layout required')
    string=sources.lookup('bootstrap','java/lang/String');factory=sources.lookup('bootstrap',V.OWNER)
    require(string is not None and factory is not None and
            all(row['origin']['source_id']=='jdk:java.base'and not row['origin'].get('generated')for row in(string,factory)) and
            (factory['id'],factory['origin']['sha256'],string['id'],string['origin']['sha256'])==
            (bootstrap['class_id'],bootstrap['class_sha256'],bootstrap['string_class'],bootstrap['string_sha256']),
            'Original bootstrap factory and String identities required')
    for name,descriptor in V.BOOTSTRAPS.items():
        member=C.source_member(sources,factory,name,descriptor)
        require(member['method']==bootstrap['methods'][name]and member['access']&0x109==9 and member['code_sha256'],
                'Original concrete static concat bootstrap declaration required')
    for ty,uid in bootstrap['conversion_methods'].items():
        member=C.source_member(sources,string,'valueOf','('+ty+')Ljava/lang/String;')
        require(member['method']==uid and member['access']&0x109==9 and member['code_sha256'],
                'Original concrete String conversion declaration required')
    cache=B.Sources();parts=[];facts=[];inputs=[];exports=[]
    for label,sha in sorted(wanted.items()):
        row=current['selected_String_concat_sites'][label];require(row==additions['selected_String_concat_sites'][label],'Exact new selected concat record')
        host=sources.classes[row['caller_class']];raw=sources.raw(host);constant=row['constant']
        require(label==row['label']==f"boom_batch_call_{host['id']}_{constant}_186"and row['opcode']==186 and
                row['class_sha256']==host['origin']['sha256']and not host['origin'].get('generated'),
                'Original Class/CP/label identity required')
        actual=raw.symbol(constant)['InvokeDynamic'];require(actual==row['source'],'Original bootstrap constants differ')
        require(row['diagnostic'] is None and row['descriptor']==actual['descriptor'] and
                type(row['assembly_unit']) is int and 0<=row['assembly_unit']<len(contract['units']),
                'Qualified original descriptor and data unit required')
        callers=[];selected=[]
        for uid,method in zip(host['method_ids'],raw.methods):
            code=raw.code(method)
            if code is None:continue
            pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==186 and op['operand']['Constant']==constant]
            if not pcs:continue
            digest=hashlib.sha256(code['bytes']).hexdigest();callers.append(uid)
            if str(uid)in current['selected_methods']:
                expected=dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],
                              code_sha256=digest,source_sha256=host['origin']['sha256'])
                require(current['selected_methods'][str(uid)]==expected,'Selected original caller identity/Code differs');selected.append(uid)
            facts.append(dict(label=label,UID=uid,PCs=pcs,Code_SHA256=digest))
        require(callers==row['caller_methods']and selected,'Exact original caller coverage and selected Code required')
        constants={str(cp):raw.symbol(cp)for cp in actual['arguments']}
        plan=V.expand(actual,constants,bootstrap['conversion_methods'],V.parser())
        require(plan==row['plan'],'Original concat recipe/conversion order differs')
        text=V.body(label,plan,bootstrap['class_id'],contract['source_layout']).partition('.code\n')[0]
        ref=contract['units'][row['assembly_unit']]['assembly'];path=A.checked(ref);inputs.append(ref)
        require(cache.fragment(path,label,text)==text and hashlib.sha256(text.encode()).hexdigest()==sha,
                'Complete cached concat data differs from original recipe')
        parts.append(text);exports.append(label+'_pool')
    return dict(render(parts, exports), sites=sorted(wanted), original_callers=facts,
                inputs=inputs, complete_cached_data_replay=True, original_recipe_and_conversions_replayed=True,
                writable_data=False, Code_emitted=False, Native_executed=False, full_game_ready=False)


def render(parts, exports):
    """Wrap the ordered constant pools in the same read-only MASM unit for selection and replay."""
    body='\n'.join(parts);definitions=set(re.findall(r'^(boom_\w+) (?:LABEL|QWORD|DWORD|WORD|BYTE)\b',body,re.M))
    references=set(re.findall(r'\bboom_\w+\b',body));imports=sorted(references-definitions)
    require(set(exports)<=definitions and not re.search(r'^\.(?:code|data\??)\b',body,re.M),
            'Only original read-only data; all requested pool definitions required')
    assembly='option casemap:none\n'+''.join('EXTERN '+n+':BYTE\n'for n in imports)
    assembly+=''.join('PUBLIC '+n+'\n'for n in exports)+body+'\nEND\n'
    return dict(assembly=assembly, exports=exports, imports=imports)
