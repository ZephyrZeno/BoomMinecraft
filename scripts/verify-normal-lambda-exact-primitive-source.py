"""Independent Class bytecode semantics for exact-static primitive Lambda plans.

semantics(blob, checked_plan, optional_record) reconstructs all three generated
methods independently: capture field declarations, typed local loads and JVM
category2 slots, reference casts, original invokestatic target, and exact result
or discard adaptation. Recorded Code lengths/hashes are checked when supplied.
No target business logic is generated or copied by this verifier.

Source eligibility, loader/module/host identity, original source selection,
namespace/prefix append and object/runtime proofs remain separate obligations.
Eight primitive Class writer shapes do not establish eight native runtime domains.
The API is pure; it neither writes outputs nor constructs a source epoch or VM.
"""
import hashlib
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

C=load('primitive_Class_independent_original_IR',ROOT/'scripts/normal-lambda-source.py')
S=C.S

def steps(raw,method):
    result=[]
    for op in C.I.stream(raw.code(method)['bytes']):
        k=op['opcode']
        if k==0x2a:result.append(('aload',0))
        elif k in (0x15,0x16,0x17,0x18,0x19):result.append((['iload','lload','fload','dload','aload'][k-0x15],op['operand']['Local']))
        elif k in (0xbb,0xc0):result.append((k,raw.class_name(op['operand']['Constant'])))
        elif k in (0xb4,0xb5,0xb7,0xb8):
            member=raw.member(op['operand']['Constant'])
            result.append((k,member['owner'],member['name'],member['descriptor'],member.get('interface',False)))
        else:
            S.check(k in (0x59,0x57,0x58,0xb0,0xb1,0xac,0xad,0xae,0xaf),'Unexpected exact-primitive generated opcode')
            result.append((k,))
    return result

def local_kind(descriptor):
    if C.reference(descriptor):return 'aload',1
    if descriptor in ('Z','B','C','S','I'):return 'iload',1
    if descriptor=='J':return 'lload',2
    if descriptor=='F':return 'fload',1
    if descriptor=='D':return 'dload',2
    raise ValueError('Unsupported primitive local descriptor')

def semantics(blob,plan,record=None):
    raw=C.I.Source(blob);captures=plan['captures'];name=plan['generated_name']
    S.check(plan['implementation']['reference_kind']==6 and plan['primitive_type_adaptation']=='exact_descriptor_identity_only',
        'Explicit exact primitive static contract required')
    S.check(raw.name==name and raw.parent=='java/lang/Object' and raw.access==0x1030 and
        raw.interfaces==[plan['interface']['name']] and raw.attrs==[],'Generated header/interface/attributes')
    S.check([{k:f[k] for k in ('name','descriptor','access','constant_value')} for f in raw.fields]==[
        dict(name='c'+str(i),descriptor=t,access=0x1012,constant_value=None) for i,t in enumerate(captures)],'Capture declaration/index order')
    constructor='('+''.join(captures)+')V'
    S.check([(m['name'],m['descriptor'],m['access']) for m in raw.methods]==[
        ('<init>',constructor,0x1002),('$capture',plan['factory_descriptor'],0x1009),(plan['sam_name'],plan['sam_descriptor'],0x1011)],
        'Generated exact three-method inventory')
    ctor=[('aload',0),(0xb7,'java/lang/Object','<init>','()V',False)]
    local=1
    for i,t in enumerate(captures):
        kind,width=local_kind(t)
        ctor += [('aload',0),(kind,local),(0xb5,name,'c'+str(i),t,False)]
        local+=width
    ctor_locals=local;ctor.append((0xb1,))
    factory=[(0xbb,name),(0x59,)];local=0
    for t in captures:
        kind,width=local_kind(t);factory.append((kind,local));local+=width
    factory_locals=local;factory += [(0xb7,name,'<init>',constructor,False),(0xb0,)]
    sam=[]
    for i,t in enumerate(captures):sam += [('aload',0),(0xb4,name,'c'+str(i),t,False)]
    local=1
    for erased,instantiated in zip(plan['sam_arguments'],plan['instantiated_arguments']):
        kind,width=local_kind(erased);sam.append((kind,local));local+=width
        if erased!=instantiated:
            S.check(C.reference(erased) and C.reference(instantiated),'Primitive SAM argument must exactly match instantiated type')
            sam.append((0xc0,instantiated if instantiated.startswith('[') else instantiated[1:-1]))
    impl=plan['implementation'];args,result=C.P.signature(impl['descriptor'])
    S.check(captures==args[:len(captures)],'Exact primitive/reference captured prefix')
    for instantiated,target in zip(plan['instantiated_arguments'],args[len(captures):]):
        if not (C.reference(instantiated) and C.reference(target)):
            S.check(instantiated==target and instantiated in ('Z','B','C','S','I','J','F','D'),'No primitive invocation conversion')
    sam.append((0xb8,impl['owner'],impl['name'],impl['descriptor'],impl['interface']))
    desired=plan['instantiated_result']
    if desired=='V' and result!='V':sam.append((0x58 if result in ('J','D') else 0x57,))
    elif C.reference(desired) and result!=desired:sam.append((0xc0,desired if desired.startswith('[') else desired[1:-1]))
    else:S.check(desired==result,'No unencoded primitive return conversion')
    final=plan['sam_result']
    if not C.reference(final):S.check(final==desired,'No erased primitive return conversion')
    sam.append((0xb0 if C.reference(final) else {'V':0xb1,'J':0xad,'F':0xae,'D':0xaf}.get(final,0xac),))
    actual=[steps(raw,m) for m in raw.methods]
    S.check(actual==[ctor,factory,sam],'Independent typed local/capture/cast/static invocation/return semantics')
    expected_locals=[ctor_locals,factory_locals,local]
    for method,max_locals in zip(raw.methods,expected_locals):
        code=raw.code(method)
        S.check(code['max_locals']==max_locals,'Exact category1/category2 JVM local slots')
    if record:
        for method,entry in zip(raw.methods,record['methods']):
            code=raw.code(method)['bytes']
            S.check(entry['code_length']==len(code) and entry['code_sha256']==hashlib.sha256(code).hexdigest(),'Recorded Code identity')
    return dict(verified=True,independent_bytecode_semantics=True,methods=3,original_handle_kind=6,invocation_opcode=184,
        captured_references=sum(C.reference(t) for t in captures),primitive_captures=[t for t in captures if not C.reference(t)],
        primitive_SAM_arguments=[t for t in plan['sam_arguments'] if not C.reference(t)],
        implementation_result=result,SAM_result=final,constructor_factory_SAM_max_locals=expected_locals,
        exact_primitive_descriptor_identity=True,business_implementation_body_copied=False)
