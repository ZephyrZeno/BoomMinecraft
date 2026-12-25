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


def _clock_body(g, sources):
    """Lower the zero-argument invokestatic and lreturn through the normal native entry."""
    plan = g['contract']
    backend = REFERENCE.B
    blob = backend.SOURCE.S.checked(g['class_file']).read_bytes()
    verified = REFERENCE.VERIFY.semantics(blob, plan, g)
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    F.require(g['object_constructor'] == F.C.source_member(sources, obj, '<init>', '()V')
              and g['layout'] == F.capture_layout(plan), 'Unexpected clock receiver layout')
    method, code, ops, pc = backend.BASE.actual_sam(g)
    F.require(pc == 0 and [(op['pc'], op['opcode']) for op in ops] == [(0, 184), (3, 173)]
              and len(code) == 4, 'Expected invokestatic followed by lreturn')
    text, pending = backend._pending_template(g, sources)
    text, pcs = backend._all_method_PCs(g, text)
    call = 'boom_m' + str(plan['implementation_member']['method'])
    F.require(text.count(' call ' + call + '\n') == 1 and not backend.BASE.normalize_result('J'),
              'Clock must preserve the full RAX result')
    return text, dict(capability=F.CLOCK.RULE, actual_SAM_Code_sha256=method['code_sha256'],
        actual_static_invoke_PC=pc, target_original_normal_entry=call, original_handle_kind=6,
        invocation_opcode=184, independent_actual_Class=verified, pending_template_inverse=pending,
        checked_marshal_spans=backend.marshal_bounds(plan), actual_three_method_PC_mapping=pcs,
        full_incoming_kind_and_pending_guard=True, first_Context32_preserved_through_cleanup=True,
        original_Java_Code_changed=False, actual_runtime_or_machine_admission=False)


def body(g,sources):
    p=g['contract'];F.verify_contract(sources,p)
    if F.CLOCK.domain(p):
        return _clock_body(g,sources)
    if F.thread_factory(p) or F.boolean_capture_function(p):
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
