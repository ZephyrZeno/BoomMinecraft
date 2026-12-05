"""Lower captured original private-nest REF5 calls with separate operand cells.

Static reference bodies are delegated byte-for-byte. The private path reuses
the checked reference closure complement and first-failure cleanup. Only the
actual invokevirtual instruction differs from the existing private-interface
lowerer; original private Code is called through its normal Java envelope.
"""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('captured_nest_assembly_source','normal-lambda-captured-nest-source.py')
P=load('captured_nest_existing_private_lowering','normal-lambda-private-interface-assembly.py')
STATIC=load('captured_nest_existing_static_lowering','normal-lambda-bulk-static-assembly.py')
check=F.require

lower,LOWER_INVERSE=F.H.project(P.lower,[
    ('elif opcode==185:','elif opcode==182:'),
    ("operand=op['operand']['Interface'];member=raw.member(operand['constant']);target=p['implementation_member']",
     "member=raw.member(op['operand']['Constant']);target=p['implementation_member']"),
    ("operand['count']==argc and argc<=16 and len(stack)==argc","argc<=16 and len(stack)==argc and not member['interface'] and target['access']&7==2"),
    ('opcode=185,original_member=target','opcode=182,original_member=target')],dict(F=F))
_body,BODY_INVERSE=F.H.project(P.body,[('private_REF9_preserved=True','original_REF5_preserved=True')],dict(F=F,lower=lower))


def body(g,sources):
    plan=g['contract'];F.verify_contract(sources,plan)
    if plan['rule']==F.C.RULE:return STATIC.body(g,sources)
    check(plan['rule']==F.H.PRIVATE_NEST_RULE and plan['implementation']['reference_kind']==5,
        'Original private-nest REF5 program required')
    text,proof=_body(g,sources)
    return text,dict(proof,original_reciprocal_nest=plan['module_access'],lower_source_inverse=LOWER_INVERSE,body_source_inverse=BODY_INVERSE)
