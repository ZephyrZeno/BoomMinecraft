"""Zero-capture reference SAMs calling original constructors with exact unboxing.

Existing initializer plans delegate unchanged. This separate rule accepts the
eight original java.base wrapper classes, without primitive widening, and keeps
actual new/dup/cast/unbox/invokespecial bytecodes. IDs and game admission remain
the build caller's responsibility.
"""
import copy
import importlib.util
from pathlib import Path
import struct

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

BASE=load('unboxing_constructor_original_sites','normal-lambda-initializer-source.py')
C=BASE.C
require=C.require
RULE='normal-lambda-public-constructor-exact-unboxing-v1'
WRAPPERS={p:('java/lang/'+owner,method)for p,owner,method in[
    ('Z','Boolean','booleanValue'),('B','Byte','byteValue'),('C','Character','charValue'),('S','Short','shortValue'),
    ('I','Integer','intValue'),('J','Long','longValue'),('F','Float','floatValue'),('D','Double','doubleValue')]}


def constructor_arguments(sources,loader,actual,target):
    require(1<=len(actual)==len(target)<=15,'Constructor receiver plus arguments must fit16 value cells')
    require(all(C.reference(t)for t in actual)and any(not C.reference(t)for t in target),'Reference arguments and at least one exact unboxing required')
    for before,after in zip(actual,target):
        if C.reference(after):require(sources.assignable(loader,before,after),'Constructor reference must widen to declared parameter')
        else:require(after in WRAPPERS and before=='L'+WRAPPERS[after][0]+';','Exact primitive wrapper required; widening deferred')
    return True


_site,SOURCE_INVERSE=BASE.project(BASE.PUBLIC.instance_site,[
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
     "require(implementation['reference_kind']==8 and implementation['name']=='<init>'and implementation['interface']is False,'Original constructor REF8 required')"),
    ("require((implementation['reference_kind']==9)==implementation['interface'],'instance_reference_kind_and_member_tag_differ')",
     "require(not captures,'Constructor unboxing profile has no captures')"),
    (BASE._receiver,"    declared_args,constructor_result=P.signature(implementation['descriptor'])\n    require(constructor_result=='V','Original constructor must return void')\n    target_args=declared_args;target_result='L'+implementation['owner']+';'"),
    ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
     "require(all(reference(v)for v in sam_args+dynamic_args),'Reference SAM arguments required')\n    constructor_arguments(sources,loader,dynamic_args,target_args)"),
    (BASE._capture,"    require(not captures,'Exact zero-capture constructor required')"),
    ("require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),\n        'instantiated_argument_must_widen_to_implementation')",
     "require(constructor_arguments(sources,loader,dynamic_args,target_args),'Exact original constructor arguments')"),
    ('ordinary_target=ordinary_instance_target(sources,target_cls,target_member)',
     'ordinary_target=ordinary_constructor(sources,target_cls,target_member)'),
    ('loader_constraints=reference_loader_constraints(sources,cls,target_cls,target_args,target_result)',
     'loader_constraints=reference_loader_constraints(sources,cls,target_cls,[t for t in target_args if reference(t)],target_result)')],
    dict(RULE=RULE,constructor_arguments=constructor_arguments,ordinary_constructor=BASE.ordinary_constructor))


def site(sources,host,constant):
    raw=sources.raw(host);tag,(bootstrap,_)=raw.cp[constant];require(tag==18,'Original invokedynamic required');_,args=raw.bootstraps[bootstrap]
    require(len(args)==3,'Original standard metafactory required');impl=C.handle(raw,args[1]);params,result=C.P.signature(impl['descriptor'])
    if impl['reference_kind']!=8 or all(C.reference(t)for t in params):return BASE.site(sources,host,constant)
    plan=_site(sources,host,constant);loader=host['origin']['loader']
    require(C.reference(plan['sam_result'])and C.reference(plan['instantiated_result'])and
        sources.assignable(loader,plan['implementation_result'],plan['instantiated_result']),'Allocated object must widen to reference SAM result')
    adapters=[]
    for index,(actual,target)in enumerate(zip(plan['instantiated_arguments'],plan['implementation_arguments'])):
        if C.reference(target):adapters.append(dict(index=index,actual=actual,declared=target,unbox=None));continue
        owner,name=WRAPPERS[target];wrapper=sources.lookup(loader,owner)
        require(wrapper is not None and wrapper['origin']['source_id']=='jdk:java.base'and wrapper['access']&0x10,'Original final bootstrap wrapper required')
        member=C.source_member(sources,wrapper,name,'()'+target)
        require(member['access']&7==1 and not member['access']&(8|0x100|0x400)and member['code_sha256'],'Original ordinary public unboxing method required')
        adapters.append(dict(index=index,actual=actual,declared=target,unbox=member,
            ordinary_target=BASE.PUBLIC.ordinary_instance_target(sources,wrapper,member),
            module_access=BASE.PUBLIC.public_module_access(sources,host,wrapper),wrapper_final=True,null_unboxing_throws=True,primitive_widening=False))
    plan['constructor_adapters']=adapters
    plan['invocation']=dict(reference_kind=8,opcode=183,allocation_opcode=187,receiver_source='new_original_target_object',
        declared_arguments=plan['implementation_arguments'],effective_arguments=['L'+impl['owner']+';']+plan['implementation_arguments'],
        declaring_owner_initialization_requested=True,exact_original_normal_member_entry_required=True,virtual_override_selection_required=False,
        result_source='allocated_object_not_void_constructor_result')
    plan['access_proof']='public_original_constructor_with_exact_original_wrapper_unboxing'
    return plan


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,'Complete original constructor/unboxing contract differs')
    return True


def generated_class(plan):
    if plan['rule']!=RULE:return BASE.generated_class(plan)
    require(not plan['captures']and len(plan['constructor_adapters'])==len(plan['sam_arguments']),'Exact constructor adapter inventory required')
    p=C.Pool();this=p.cls(plan['generated_name']);parent=p.cls('java/lang/Object');interface=p.cls(plan['interface']['name']);code_name=p.utf('Code')
    def ref(code,opcode,index):code.extend(bytes([opcode])+struct.pack('>H',index))
    def invoke(code,opcode,member):ref(code,opcode,p.member(10,member['owner'],member['name'],member['descriptor']))
    ctor=bytearray([42]);invoke(ctor,183,dict(owner='java/lang/Object',name='<init>',descriptor='()V'));ctor.append(177)
    factory=bytearray();ref(factory,187,this);factory.append(89);invoke(factory,183,dict(owner=plan['generated_name'],name='<init>',descriptor='()V'));factory.append(176)
    impl=plan['implementation'];sam=bytearray();ref(sam,187,p.cls(impl['owner']));sam.append(89)
    for index,(erased,actual,adapter)in enumerate(zip(plan['sam_arguments'],plan['instantiated_arguments'],plan['constructor_adapters'])):
        sam.extend([25,index+1])
        if erased!=actual:ref(sam,192,p.cls(actual if actual.startswith('[')else actual[1:-1]))
        if adapter['unbox']is not None:invoke(sam,182,adapter['unbox'])
    invoke(sam,183,impl);sam.append(176)
    methods=[(0x1002,p.utf('<init>'),p.utf('()V'),1,ctor),(0x1009,p.utf('$capture'),p.utf(plan['factory_descriptor']),0,factory),
        (0x1011,p.utf(plan['sam_name']),p.utf(plan['sam_descriptor']),len(plan['sam_arguments'])+1,sam)]
    blob=bytearray(b'\xca\xfe\xba\xbe\0\0\0A')+struct.pack('>H',len(p.entries)+1)+b''.join(p.entries)+struct.pack('>6H',0x1030,this,parent,1,interface,0)+struct.pack('>H',3)
    for flags,name,descriptor,locals_,code in methods:
        blob+=struct.pack('>5HIHHI',flags,name,descriptor,1,code_name,len(code)+12,64,locals_,len(code))+code+b'\0\0\0\0'
    return bytes(blob+b'\0\0')


def discover(sources,host,method_id,trigger):
    raw=sources.raw(host);methods=dict(zip(host['method_ids'],raw.methods));require(method_id in methods,'Original method required');method=methods[method_id];code=raw.code(method)
    require(code is not None,'Original concrete Code required');contracts=[];other=[]
    import hashlib
    for op in C.I.stream(code['bytes']):
        if op['opcode']!=186:continue
        constant=op['operand']['Constant'];symbol=raw.symbol(constant)['InvokeDynamic']
        if symbol['bootstrap']['owner']!=C.BOOTSTRAP:other.append(dict(PC=op['pc'],CP=constant,symbol=symbol));continue
        plan=site(sources,host,constant);require(not plan['captures'],'Complete method cohort requires zero captures')
        require(plan['source_instruction']==dict(method=method_id,name=method['name'],descriptor=method['descriptor'],pc=op['pc'],code_sha256=hashlib.sha256(code['bytes']).hexdigest()),'Exact original method/PC/Code required')
        contracts.append(plan)
    require(any(p['constant']==trigger for p in contracts),'Original trigger required')
    return dict(verified=True,host=copy.deepcopy(host),method_id=method_id,trigger=trigger,contracts=contracts,other_dynamic_sites=other,
        original_Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),Code_emitted=False,dependencies_selected=False,identities_allocated=False,full_game_ready=False)
