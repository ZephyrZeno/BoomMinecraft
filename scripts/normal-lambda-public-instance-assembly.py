"""Source-checked REF5/9 lowering with full Context32 and actual Class PCs.

Ordinary overrides use the complete original dispatch contract. A concrete
normal Java entry is admitted separately only when the original Class/method
flags prove it cannot be overridden. Both paths check the receiver; neither
initializes the target owner or calls an unqualified declaration body.
"""
from pathlib import Path
import hashlib,importlib.util,json,re

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('public_instance_complete_contract','normal-lambda-shared-cp-source.py')
A=load('public_instance_preserved_renderer','normal-lambda-instance-assembly.py')
B=load('public_instance_published_Context32','normal-lambda-ref-z-static-assembly.py')
H=load('public_instance_Source_inverses','normal-lambda-initializer-source.py')
V=load('public_instance_independent_Class','verify-normal-lambda-shared-cp-source.py')
D=load('public_instance_original_dispatch','original-dispatch-data-source.py')
check=F.require
_dispatch_readers={}


def dispatch_reader(sources):
    ref=sources.summary['dispatch']['index'];D.A.checked(ref)
    key=(ref['path'],ref['digest']['size'],ref['digest']['sha256'])
    if key not in _dispatch_readers:_dispatch_readers[key]=D.D.Dispatch(sources.summary['dispatch'],D.B.Sources())
    return _dispatch_readers[key]


def domain(plan):
    return(plan.get('rule')in(F.BASE.RULE,F.RULE)and plan['implementation']['reference_kind']in(5,9)
        and all(F.C.reference(t)for t in plan['captures']+plan['sam_arguments']+plan['instantiated_arguments']+plan['implementation_arguments'])
        and len(plan['captures'])<=15 and len(plan['implementation_arguments'])<=16)


class MissingFinalEntry(ValueError):
    """The original declaration is final and concrete but its Code is still unselected."""


def binding(sources,plan,selection,available_symbols):
    """Return a canonical, revalidated invocation recipe; do not select any Code."""
    check(domain(plan)and isinstance(available_symbols,set),'Qualified instance domain and explicit available symbols required')
    F.verify_contract(sources,plan);member=plan['implementation_member'];owner=sources.classes[member['class_id']];raw=sources.raw(owner)
    check(owner['access']==raw.access and owner['origin']['sha256']==member['class_sha256'],'Actual original owner flags and Class required')
    check(plan['ordinary_target']['CallerSensitive']is False and plan['ordinary_target']['signature_polymorphic']is False and
        not plan['invocation']['declaring_owner_initialization_requested']and not plan['invocation']['direct_declared_Java_body_required'],
        'Ordinary non-CallerSensitive instance invocation only')
    try:ordinary=A.original_dispatch(plan,selection,available_symbols)
    except A.MissingDispatch:ordinary=None
    if ordinary is not None:
        reader=dispatch_reader(sources);site=reader.site(ordinary['label']);table=reader.table(site['table'])
        check(ordinary['site']==site and ordinary['table']==table,'Complete original site/table replay; receiver pruning forbidden')
        check(ordinary['label']in selection['selected_function_sha256'],'Original dispatch Code must be selected')
        return dict(kind='ordinary-original-dispatch',label=ordinary['label'],ordinary_dispatch=ordinary,
            source_table_and_constraints_replayed=True,receiver_checked_by_original_dispatch=True,
            declaring_owner_initialized=False,direct_declaration_body=False)
    if not (plan['implementation']['reference_kind']==5 and not owner['access']&0x200 and (owner['access']|member['access'])&16):
        raise A.MissingDispatch('Overridable target requires a selected complete original dispatch contract')
    check(member['code_sha256']and not member['access']&(8|0x100|0x400),'Non-overridable normal concrete Java entry required')
    declaration=next(m for uid,m in zip(owner['method_ids'],raw.methods)if uid==member['method']);code=raw.code(declaration)
    check(declaration['access']==member['access']and hashlib.sha256(code['bytes']).hexdigest()==member['code_sha256'],
        'Actual original final owner/member flags and Code required')
    expected=dict(class_id=member['class_id'],name=member['name'],descriptor=member['descriptor'],code_sha256=member['code_sha256'],source_sha256=member['class_sha256'])
    uid=member['method'];entry='boom_m'+str(uid)
    if str(uid) not in selection['selected_methods']:
        raise MissingFinalEntry('Actual original normal entry and body must already be Source selected')
    check(selection['selected_methods'].get(str(uid))==expected and entry in available_symbols and
        all(re.fullmatch('[0-9a-f]{64}',selection['selected_function_sha256'].get(name,''))for name in(entry,entry+'_body')),
        'Actual original normal entry and body must already be Source selected')
    return dict(kind='source-final-normal-entry',label=entry,original_member=member,
        original_owner_access=raw.access,original_member_access=declaration['access'],
        final_owner=bool(raw.access&16),final_member=bool(declaration['access']&16),
        owner_Class_SHA256=owner['origin']['sha256'],original_Code_SHA256=member['code_sha256'],
        receiver_heap_and_assignability_and_null_checked=True,normal_entry_not_body=True,
        declaring_owner_initialized=False,direct_declaration_body=False,
        transformation_or_loader_replacement_requires_revalidation=True)


def call_source(g,route):
    mid=g['methods'][2]['id'];label=route['label'];guard=''
    if route['kind']=='source-final-normal-entry':
        holder=g['contract']['implementation_member']['class_id']
        guard=f''' mov rax,QWORD PTR [rsp+64]
 test rax,rax
 jz lambda_m{mid}_null
 mov QWORD PTR [rsp+328],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 test eax,eax
 jz lambda_m{mid}_bad
 mov rcx,QWORD PTR [rsp+328]
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{holder}
 mov r9,rbx
 call boom_runtime_cast
 cmp DWORD PTR [rbx],0
 jne lambda_m{mid}_throw
'''
    else:check(route['kind']=='ordinary-original-dispatch','Unknown invocation recipe')
    return guard+f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call {label}
 cmp DWORD PTR [rbx],0
 jne lambda_m{mid}_throw
'''


_old_binding_guard="""check(kind in (5, 9) and binding and binding['site']['opcode'] == {5: 182, 9: 185}[kind],
          'An exact original ordinary instance dispatch binding is required')"""
_old_member_guard="""check(binding['site']['resolved_method'] == plan['implementation_member']['method'] and
          binding['site']['descriptor'] == plan['implementation']['descriptor'],
          'Dispatch binding and original instance member differ')"""
_old_after="""after = f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call {binding['label']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
'''"""
_instance_template,TEMPLATE_INVERSE=H.project(A.body,[
    (_old_binding_guard,"check(kind in(5,9)and binding==_checked_binding,'Independently replayed instance binding required')"),
    (_old_member_guard,"check(binding==_checked_binding,'Original final or complete dispatch recipe required')"),
    (_old_after,'after=call_source(g,binding)'),
    ('target_original_dispatch=binding','target_instance_binding=binding'),
],dict(call_source=call_source))

_pending_template,PENDING_INVERSE=H.project(B._pending_template,[
    ('original = BASE._primitive_template(g, sources)','original = _instance_template(g, sources)'),
    ("callee in known or re.fullmatch(r'boom_m[0-9]+', callee)","callee in known or callee in _bound_symbols or re.fullmatch(r'boom_m[0-9]+', callee)"),
],{})


def return_opcode(g,name):
    if name=='<init>':return 177
    if name=='$capture':return 176
    result=g['contract']['sam_result']
    return 176 if F.C.reference(result)else dict(V=177,J=173,F=174,D=175).get(result,172)


def invocation_constant(op):
    return op['operand']['Interface']['constant']if op['opcode']==185 else op['operand']['Constant']


def exact_long_result(plan, method, declaration):
    """Check the erased SAM and the actual Class before mapping lreturn."""
    descriptor = method['descriptor']
    if descriptor != declaration['descriptor'] or descriptor != plan['sam_descriptor']:
        return False
    if descriptor in ('(J)J', '()J'):
        return True
    return (descriptor == '(Ljava/lang/Object;)J' and not plan['captures']
            and plan['sam_arguments'] == ['Ljava/lang/Object;']
            and plan['implementation']['reference_kind'] == 5
            and plan['invocation']['receiver_source'] == 'SAM0'
            and plan['implementation']['descriptor'] == '()J'
            and plan['instantiated_result'] == plan['implementation_result'] == 'J')


_all_method_PCs,PC_INVERSE=H.project(B._all_method_PCs,[
    ("raw.member(o['operand']['Constant'])","raw.member(invocation_constant(o))"),
    ("method['descriptor'] in ('(J)J', '()J')", "exact_long_result(g['contract'], method, declaration)"),
    ("(177 if name == '<init>' else 176)",'return_opcode(g,name)'),
],dict(return_opcode=return_opcode,invocation_constant=invocation_constant,exact_long_result=exact_long_result))


def body(g,sources,route,*,selection,available_symbols):
    plan=g['contract'];check(domain(plan),'Public instance reference contract required');F.verify_contract(sources,plan)
    chosen=binding(sources,plan,selection,available_symbols);check(route==chosen,'Canonical original invocation recipe changed')
    before=hashlib.sha256(json.dumps(g,sort_keys=True).encode()).hexdigest();blob=V.S.checked(g['class_file']).read_bytes();class_proof=V.semantics(blob,plan,g)
    fields=g['layout']['fields'];check(g['layout']==dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=[dict(id=f['id'],index=i,name='c'+str(i),descriptor=t,offset=8*i,reference=True,storage_bytes=8)for i,(f,t)in enumerate(zip(fields,plan['captures']))])and len(fields)==len(plan['captures']),'Exact reference capture declarations and layout')
    obj=sources.lookup('bootstrap','java/lang/Object');check(g['object_constructor']==F.C.source_member(sources,obj,'<init>','()V'),'Exact original Object constructor normal entry')
    spans=B.marshal_bounds(plan);render=type(_instance_template)(_instance_template.__code__,dict(_instance_template.__globals__,_checked_binding=chosen),_instance_template.__name__,_instance_template.__defaults__)
    template,invocation_proof=render(g,sources,chosen);normalization=None;result=plan['sam_result']
    if not F.C.reference(result)and result!='V':
        anchor=' mov QWORD PTR [rsp+320],rax\n';check(template.count(anchor)==1,'One scalar result store');normalization=B.BASE.normalize_result(result);template=template.replace(anchor,normalization+anchor,1)
    def exact_template(record,inputs):check(record is g and inputs is sources,'Only this independently checked Class');return template
    pending=type(_pending_template)(_pending_template.__code__,dict(_pending_template.__globals__,_instance_template=exact_template,_bound_symbols={chosen['label']}),_pending_template.__name__,_pending_template.__defaults__)
    text,context_proof=pending(g,sources);text,PCs=_all_method_PCs(g,text)
    check(before==hashlib.sha256(json.dumps(g,sort_keys=True).encode()).hexdigest(),'Original rule, provenance and runtime identities unchanged')
    return text,dict(capability='public-instance-reference-full-Context32-v1',reference_kind=plan['implementation']['reference_kind'],invocation_binding=chosen,
        original_instance_template_inverse=TEMPLATE_INVERSE,invocation_projection=invocation_proof,
        Context_boundary_source_inverse=PENDING_INVERSE,new_template_inverse=context_proof,
        actual_PC_mapper_source_inverse=PC_INVERSE,actual_three_method_PC_mapping=PCs,
        independent_actual_Class=class_proof,checked_marshal_spans=spans,scalar_result_normalization=normalization,
        full_incoming_kind_and_pending_guard=True,first_Context32_preserved_through_cleanup=True,failure_returns_zero=True,
        no_target_owner_initialization=True,normal_entry_not_unqualified_declaration_body=True,
        recorded_contract_and_provenance_unchanged=True,original_Java_Code_changed=False,
        Source_only=True,actual_runtime_or_machine_admission=False)
