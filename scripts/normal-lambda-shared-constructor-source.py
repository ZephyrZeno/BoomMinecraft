"""Shared original CP noarg REF8, same-host package constructor Source.

Existing public REF5/9 contracts and Class bytes delegate unchanged. The new
rule has no captures/parameters, a real own package-visible concrete ()V ctor,
and a reference return assignable through the instantiated SAM. Private and
foreign constructors remain deferred. No IDs, namespace, ASM or runtime writes.
"""
import copy
import hashlib
import importlib.util
import inspect
from pathlib import Path
import re
import sys
import types


ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())
sp=importlib.util.spec_from_file_location('shared_ctor699_formal_shared',ROOT/'scripts/normal-lambda-shared-cp-source.py')
X=importlib.util.module_from_spec(sp);sys.modules[sp.name]=X;sp.loader.exec_module(X)
BASE,C,S,I=X.BASE,X.C,X.S,X.I
require=BASE.require
RULE='normal-lambda-shared-cp-own-package-noarg-constructor-v1'
POLICY=dict(shared_CP_all_occurrences_required=True,original_handle_kind=8,
    constructor_access=0,same_original_lookup_host_loader_module_package_only=True,
    captures=False,SAM_parameters=False,private_or_foreign_constructors=False,
    constructor_descriptor='()V',SAM_Code='new/dup/invokespecial/areturn',
    allocation_and_owner_initialization_at_SAM=True,target_initialization_at_factory=False,
    original_Java_Code_modified=False,ID_allocation=False,runtime_admitted=False)
PROJECTIONS=[]


def project(function,edits,scope):
    original=inspect.getsource(function);current=original
    for before,after in edits:
        require(current.count(before)==1,'Exact constructor Source seam: '+before[:80])
        current=current.replace(before,after,1)
    restored=current
    for before,after in reversed(edits):
        require(restored.count(after)==1,'Unambiguous complete constructor Source inverse')
        restored=restored.replace(after,before,1)
    require(restored==original,'Whole formal function Source inverse')
    namespace=dict(scope);exec(compile(current,str(Path(__file__).resolve()),'exec'),namespace)
    name=re.search(r'^def (\w+)\(',current)[1]
    PROJECTIONS.append(dict(original_function=function.__name__,original_module=S.artifact(inspect.getsourcefile(function)),
        original_Source=original,projected_Source=current,edits=[dict(before=a,after=b)for a,b in edits],
        complete_original_function_inverse=True))
    return namespace[name]


_ordinary=project(BASE.ordinary_instance_target,[
    ('def ordinary_instance_target(', 'def ordinary_constructor_target('),
    ("require(not member['name'].startswith('<'),'special_instance_invocation_deferred')",
     "require(member['name']=='<init>' and member['descriptor']=='()V' and member['access']==0,\n"
     "        'only_package_noarg_constructor_target')\n"
     "    require(decl['code'] is not None and hashlib.sha256(decl['code'][0]).hexdigest()==member['code_sha256'],\n"
     "        'original_constructor_Code_digest_differs')")],BASE.__dict__)

_arity="""    declared_args,target_result=P.signature(implementation['descriptor'])
    target_args=['L'+implementation['owner']+';']+declared_args
    require(len(sam_args)==len(dynamic_args) and len(captures)+len(dynamic_args)==len(target_args),'capture_SAM_target_arity')
    require(len(captures)<=15 and len(sam_args)<=15 and len(target_args)<=16,'normal_value_ABI_capacity')
    require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')
    receiver=captures[0] if captures else dynamic_args[0]
    require(sources.assignable(loader,receiver,target_args[0]),'instance_receiver_subtype_required')
    require(captures[1:]==target_args[1:len(captures)] if captures else True,'exact_nonreceiver_capture_types_required')
    require(all(sources.assignable(loader,t,u) for u,t in zip(sam_args,dynamic_args)),'instantiated_argument_subtype_required')
    require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),
        'instantiated_argument_must_widen_to_implementation')
"""
_ctor_arity="""    declared_args,constructor_result=P.signature(implementation['descriptor'])
    target_args=declared_args;target_result='L'+implementation['owner']+';'
    require(captures==sam_args==dynamic_args==declared_args==[] and constructor_result=='V',
        'only_non_capturing_noarg_constructor_SAM')
    require(reference(sam_result) and reference(dynamic_result) and
        sources.assignable(loader,target_result,dynamic_result),'constructor_result_must_widen_to_instantiated_SAM')
"""
_access="""    require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,
        'public_original_declared_instance_target_required')
    ordinary_target=ordinary_instance_target(sources,target_cls,target_member)
"""
_ctor_access="""    require(cls==sources.classes[cls['id']] and target_cls==cls and
        target_cls['origin']['loader'] in sources.summary['class_literals']['loader_keys'],
        'exact_original_same_lookup_host_constructor_required')
    require(target_member['access']==0 and target_member['name']=='<init>' and
        target_member['descriptor']=='()V' and target_member['code_sha256'] and
        not target_cls['access']&(0x200|0x400|0x2000|0x4000|0x8000),
        'only_own_package_concrete_noarg_constructor')
    ordinary_target=ordinary_constructor_target(sources,target_cls,target_member)
"""
_invocation="""        invocation=dict(reference_kind=implementation['reference_kind'],opcode=0xb9 if implementation['reference_kind']==9 else 0xb6,
            receiver_source='capture0' if captures else 'SAM0',declared_arguments=declared_args,effective_arguments=target_args,
            declaring_owner_initialization_requested=False,direct_declared_Java_body_required=False),
"""
_ctor_invocation="""        invocation=dict(reference_kind=8,opcode=183,allocation_opcode=187,allocation_PC=0,constructor_PC=4,
            receiver_source='new_allocation',declared_arguments=[],effective_arguments=[],
            declaring_owner_initialization_requested=True,target_initialization_in_factory=False,
            direct_declared_Java_body_required=False,exact_original_normal_constructor_entry_required=True,
            constructor_result='V',returned_value_is_new_object=True),
        constructor_access=dict(mode='same_original_lookup_host_package_constructor',
            host_class_id=cls['id'],declaring_class_id=target_cls['id'],original_class_access=target_cls['access'],
            original_member_access=0,loader=loader,source_id=cls['origin']['source_id'],
            package=cls['name'].rpartition('/')[0],private_access_required=False,
            raw_NestHost_invented=False,HCD_identity_assigned=False),
"""
_site=project(BASE.instance_site,[
    ('def instance_site(', 'def constructor_site('),
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')\n"
     "    require((implementation['reference_kind']==9)==implementation['interface'],'instance_reference_kind_and_member_tag_differ')",
     "require(implementation['reference_kind']==8 and implementation['interface'] is False and\n"
     "        implementation['name']=='<init>' and implementation['descriptor']=='()V','exact_REF8_noarg_constructor_required')"),
    (_arity,_ctor_arity),(_access,_ctor_access),
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(len(occurrences)>1,'real_shared_original_constructor_CP_required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label='),
    (_invocation,_ctor_invocation),
    ("access_proof='public_declared_instance_member_with_original_module_and_loader_identity'",
     "access_proof='same_original_loader_module_package_declared_constructor'")],
    dict(BASE.__dict__,RULE=RULE,ordinary_constructor_target=_ordinary))

_writer_source=inspect.getsource(C.generated_class)
_sam_start=_writer_source.index('    sam=bytearray()\n')
_sam_end=_writer_source.index('    methods=[',_sam_start)
_old_sam=_writer_source[_sam_start:_sam_end]
_new_sam="""    impl=plan['implementation'];sam=bytearray()
    ref(sam,0xbb,p.cls(impl['owner']));sam.append(0x59)
    ref(sam,0xb7,p.member(10,impl['owner'],'<init>','()V'));sam.append(0xb0)
"""
_writer=project(C.generated_class,[(_old_sam,_new_sam)],C.__dict__)
_instructions=project(X.instructions,[],dict(X.__dict__,RULE=RULE))


def contract_shape(plan):
    impl=plan['implementation'];member=plan['implementation_member'];host=plan['host'];access=plan['constructor_access']
    require(plan['rule']==RULE and (impl['reference_kind'],impl['interface'],impl['name'],impl['descriptor'])==(8,False,'<init>','()V'),
        'exact_constructor_rule_and_original_handle')
    require(plan['captures']==plan['sam_arguments']==plan['instantiated_arguments']==[] and
        plan['implementation_arguments']==[] and member['access']==0 and
        (member['owner'],member['name'],member['descriptor'])==(host['name'],'<init>','()V') and
        member['class_id']==host['class_id'] and member['loader']==host['origin']['loader'] and
        member['source_id']==host['origin']['source_id'] and member['class_sha256']==host['origin']['sha256'] and
        re.fullmatch('[0-9a-f]{64}',member['code_sha256']), 'own_package_constructor_proof_links')
    require(access==dict(mode='same_original_lookup_host_package_constructor',host_class_id=host['class_id'],
        declaring_class_id=host['class_id'],original_class_access=access['original_class_access'],original_member_access=0,
        loader=host['origin']['loader'],source_id=host['origin']['source_id'],package=host['name'].rpartition('/')[0],
        private_access_required=False,raw_NestHost_invented=False,HCD_identity_assigned=False) and
        not access['original_class_access']&(0x200|0x400|0x2000|0x4000|0x8000), 'exact_nonprivate_package_access_domain')
    require(plan['invocation']==dict(reference_kind=8,opcode=183,allocation_opcode=187,allocation_PC=0,constructor_PC=4,
        receiver_source='new_allocation',declared_arguments=[],effective_arguments=[],declaring_owner_initialization_requested=True,
        target_initialization_in_factory=False,direct_declared_Java_body_required=False,
        exact_original_normal_constructor_entry_required=True,constructor_result='V',returned_value_is_new_object=True),
        'constructor_allocation_initialization_and_return_protocol')
    require(plan['implementation_result']=='L'+host['name']+';' and
        C.reference(plan['sam_result']) and C.reference(plan['instantiated_result']), 'constructed_reference_result')
    _instructions(plan)


def site(sources,host,constant):
    raw=sources.raw(host);tag,(bsm,_)=raw.cp[constant];require(tag==18,'original_invokedynamic_required')
    _,args=raw.bootstraps[bsm];require(len(args)==3,'standard_three_argument_metafactory_required')
    if BASE.handle(raw,args[1])['reference_kind']!=8:return X.site(sources,host,constant)
    result=_site(sources,host,constant);contract_shape(result)
    require(result['source_instructions']==X.occurrences(sources,host,constant),'all_original_constructor_occurrences_required')
    return result


def instructions(contract):
    if contract['rule']!=RULE:return X.instructions(contract)
    return _instructions(contract)


def verify_contract(sources,contract):
    if contract['rule']!=RULE:return X.verify_contract(sources,contract)
    contract_shape(contract)
    actual=site(sources,sources.classes[contract['host']['class_id']],contract['constant'])
    require(actual==contract,'complete_original_Class_Code_CP_constructor_contract_differs')
    return copy.deepcopy(instructions(contract))


def generated_class(contract):
    if contract['rule']!=RULE:return X.generated_class(contract)
    contract_shape(contract)
    return _writer(contract)


def rebound(function,**updates):
    namespace=dict(function.__globals__,**updates)
    result=types.FunctionType(function.__code__,namespace,function.__name__,function.__defaults__,function.__closure__)
    require(result.__code__.co_code==function.__code__.co_code,'unchanged formal metadata function bytecode')
    return result


instruction_origin=rebound(X.instruction_origin,instructions=instructions)
verify_instruction_origin=rebound(X.verify_instruction_origin,verify_contract=verify_contract,instruction_origin=instruction_origin)
selected_callers=rebound(X.selected_callers,verify_contract=verify_contract)
record=rebound(X.record,verify_contract=verify_contract,generated_class=generated_class,instruction_origin=instruction_origin)
