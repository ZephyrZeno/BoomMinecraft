"""Exact boolean/int/float and single/shared reference static Lambda assembly Source."""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('static_cohort_assembly_source','normal-lambda-static-cohort-source.py')
STATIC=load('static_cohort_assembly_reference','normal-lambda-bulk-static-assembly.py')
INT=load('static_cohort_assembly_int','normal-lambda-int-reference-assembly.py')
BOOLEAN=load('static_cohort_assembly_boolean','normal-lambda-ref-z-static-assembly.py')
FLOAT=load('static_cohort_assembly_float','normal-lambda-float-reference-assembly.py')
P=load('static_cohort_checked_reference_template','normal-lambda-private-interface-assembly.py')
REFERENCE=load('static_cohort_reference_context','normal-lambda-reference-context-assembly.py')
_lower,SHARED_LOWER_INVERSE=F.H.project(P.lower,[
    ('elif opcode==185:','elif opcode==184:'),
    ("operand=op['operand']['Interface'];member=raw.member(operand['constant']);target=p['implementation_member']",
     "member=raw.member(op['operand']['Constant']);target=p['implementation_member']"),
    ('argc=1+len(args)','argc=len(args)'),
    ("operand['count']==argc and argc<=16 and len(stack)==argc","argc<=16 and len(stack)==argc and target['access']&8"),
    ("text+=f' cmp QWORD PTR [rsp+64],0\\n je lambda_m{mid}_null\\n mov rcx,rbx\\n lea rdx,[rsp+64]\\n call boom_m{target[\"method\"]}\\n'+guards()",
     "text+=f' lea rcx,boom_class{target[\"class_id\"]}\\n mov rdx,rbx\\n call boom_class_ensure32\\n'+guards()+f' mov rcx,rbx\\n lea rdx,[rsp+64]\\n call boom_m{target[\"method\"]}\\n'+guards()"),
    ('opcode=185,original_member=target,private_non_overridable=True,normal_Java_envelope=True,owner_initialization=False',
     'opcode=184,original_member=target,private_non_overridable=False,normal_Java_envelope=True,owner_initialization=True')],dict(F=F))
_shared,SHARED_ASM_INVERSE=F.H.project(P.body,[
    ('private_REF9_preserved=True','original_shared_REF6_preserved=True'),
    ('owner_initialization_at_SAM=False','owner_initialization_at_SAM=True')],dict(F=F,lower=_lower))


def body(g,sources):
    p=g['contract'];F.verify_contract(sources,p)
    if F.thread_factory(p):
        return BOOLEAN.body(g,sources)
    if p['rule']==F.E.RULE:
        return FLOAT.body(g,sources)if FLOAT.domain(p)else INT.body(g,sources)
    if p['rule']==F.SHARED_RULE and F.thread_handler(p):
        text,proof=REFERENCE.body(g,sources)
        return text,dict(proof,complete_shared_original_instructions=F.instructions(p))
    if p['rule']==F.SHARED_RULE:
        text,proof=_shared(g,sources)
        return text,dict(proof,complete_shared_original_instructions=F.instructions(p),shared_Source_inverse=SHARED_ASM_INVERSE,shared_lower_inverse=SHARED_LOWER_INVERSE)
    return REFERENCE.body(g,sources)
