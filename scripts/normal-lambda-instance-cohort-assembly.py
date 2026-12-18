"""Instance SAM lowering through original dispatch, source tables or Class query ASM."""
from pathlib import Path
import copy,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('instance_cohort_contracts','normal-lambda-instance-cohort-source.py')
OLD=load('instance_cohort_preserved_ASM','normal-lambda-public-instance-assembly.py')
TABLES=load('instance_cohort_table_authority','instance-handle-dispatch-source.py')
A=TABLES.A;require=F.require;domain=OLD.domain
NATIVE_LABEL='boom_handle_Class_isInstance'
IS_INSTANCE_OP=7  # src/compiler/batch_classes.rs, boom_java_class_query
_qualifications={}


def qualify(sources,namespace_ref,proof_ref):
    """Keep one independently replayed authority, rather than trust caller flags."""
    key=(id(sources),json.dumps([namespace_ref,proof_ref],sort_keys=True))
    if key not in _qualifications:
        _qualifications[key]=TABLES.qualify(sources,namespace_ref,proof_ref)
    return copy.deepcopy(_qualifications[key])


def native_bridge():
    """Use the batch Class pool and preserve any pending exception on entry."""
    return f'''option casemap:none
EXTERN boom_java_class_query:PROC
EXTERN boom_java_class_pool:BYTE
.code
PUBLIC {NATIVE_LABEL}
{NATIVE_LABEL} PROC
 test rcx,rcx
 jz handle_Class_isInstance_zero
 cmp DWORD PTR [rcx],0
 jne handle_Class_isInstance_zero
 cmp QWORD PTR [rcx+16],0
 jne handle_Class_isInstance_zero
 lea r8,boom_java_class_pool
 mov r9d,{IS_INSTANCE_OP}
 jmp boom_java_class_query
handle_Class_isInstance_zero:
 xor eax,eax
 ret
{NATIVE_LABEL} ENDP
END
'''


def native_route(sources,plan):
    member=plan['implementation_member'];owner=sources.classes[member['class_id']];raw=sources.raw(owner)
    require((owner['name'],member['name'],member['descriptor'])==('java/lang/Class','isInstance','(Ljava/lang/Object;)Z')and owner['origin']['loader']=='bootstrap'and owner['origin']['source_id']=='jdk:java.base'and raw.access&0x211==0x11,'Only the original final Class.isInstance declaration is supported here')
    require(plan['implementation']['reference_kind']==5 and member['access']==0x101 and member['code_sha256']is None,'Exact original public native Class.isInstance required')
    actual=F.C.source_member(sources,owner,member['name'],member['descriptor']);require(actual==member,'Original Class query declaration differs')
    return dict(kind='source-Class-isInstance-assembly-service',label=NATIVE_LABEL,original_member=member,
        original_owner_access=raw.access,native_runtime_source=A.artifact(ROOT/'native/runtime/java_classes.asm'),
        production_call_ABI_source=A.artifact(ROOT/'src/compiler/batch_classes.rs'),
        pool='boom_java_class_pool',service='boom_java_class_query',operation=IS_INSTANCE_OP,
        receiver_and_object_checked_by_canonical_Class_query=True,declaring_owner_initialized=False,
        direct_declaration_body=False,Java_body_supplied=False,original_native_implementation_reused=True,
        incoming_kind_and_pending_preserved=True,transformation_or_loader_replacement_requires_revalidation=True)


def table_route(sources,plan,qualification):
    require(qualification is not None and qualification['verified']and qualification['independent_Class_selection']and not qualification['game_execution_proven'],'Independent original/derived Class table qualification required')
    require(qualification==qualify(sources,qualification['namespace'],qualification['proof']),'Complete independently replayed table authority differs')
    member=plan['implementation_member'];matches=[t for t in qualification['tables']if(t['member']['uid'],t['member']['interface'])==(member['method'],plan['implementation']['reference_kind']==9)]
    require(len(matches)==1,'Exactly one complete source-owned handle table required');t=matches[0];m=t['member']
    require((m['class_id'],m['name'],m['descriptor'],m['access'],m['class_sha256'],m['code_sha256'])==(member['class_id'],member['name'],member['descriptor'],member['access'],member['class_sha256'],member['code_sha256']),'Source-owned table binds a different original declaration')
    return dict(kind='source-owned-instance-handle-dispatch',label=t['invocation'],table=t,
        source_qualification=qualification['proof'],namespace=qualification['namespace'],
        independent_Class_selection=True,complete_receiver_inventory=True,receiver_pruning=False,
        original_Java_caller_claimed=False,declaring_owner_initialized=False,direct_declaration_body=False,
        original_target_execution_proven=False,transformation_or_loader_replacement_requires_revalidation=True)


def binding(sources,plan,selection,available_symbols,qualification=None):
    require(domain(plan),'Qualified public instance domain required');F.verify_contract(sources,plan)
    try:return OLD.binding(sources,plan,selection,available_symbols)
    except ValueError:pass
    m=plan['implementation_member']
    if(m['owner'],m['name'],m['descriptor'])==('java/lang/Class','isInstance','(Ljava/lang/Object;)Z'):return native_route(sources,plan)
    return table_route(sources,plan,qualification)


def call_source(g,route):
    if route['kind']in('ordinary-original-dispatch','source-final-normal-entry'):return OLD.call_source(g,route)
    require(route['kind']in('source-owned-instance-handle-dispatch','source-Class-isInstance-assembly-service'),'Unknown source-owned instance invocation')
    mid=g['methods'][2]['id']
    return f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call {route['label']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{mid}_throw
'''


def body(g,sources,route,*,selection,available_symbols,qualification=None):
    checked=binding(sources,g['contract'],selection,available_symbols,qualification);require(checked==route,'Canonical original or source-owned route differs')
    if route['kind']in('ordinary-original-dispatch','source-final-normal-entry'):
        return OLD.body(g,sources,route,selection=selection,available_symbols=available_symbols)
    template=types.FunctionType(OLD._instance_template.__code__,dict(OLD._instance_template.__globals__,call_source=call_source),OLD._instance_template.__name__,OLD._instance_template.__defaults__)
    def chosen(*args):return binding(*args,qualification=qualification)
    lower=types.FunctionType(OLD.body.__code__,dict(OLD.body.__globals__,binding=chosen,_instance_template=template),OLD.body.__name__,OLD.body.__defaults__)
    text,proof=lower(g,sources,route,selection=selection,available_symbols=available_symbols)
    return text,dict(proof,capability='source-owned-instance-cohort-full-Context32-v1',
        preserved_renderer=A.artifact(OLD.__file__),actual_original_or_generated_Class_invocation=True,
        native_Java_body_not_fabricated=True,source_owned_route=route,original_target_execution_proven=False)
