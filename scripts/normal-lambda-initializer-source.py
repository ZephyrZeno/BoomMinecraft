"""Complete zero-capture reference-SAM initializer cohorts, including adapters.

Existing reference rules are delegated unchanged. New rules serialize public
reference-argument constructors and exact Byte/Integer static scalar adapters.
This module emits Class bytes and Source contracts, never native game Code.
"""
import copy
import hashlib
import importlib.util
import inspect
from pathlib import Path
import struct

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
C=load('initializer_original_reference','normal-lambda-source.py')
PUBLIC=load('initializer_original_instance','normal-lambda-instance-source.py')
MODULE=load('initializer_original_static_module','normal-lambda-static-module-source.py')
PACKAGE=load('initializer_original_package_instance','normal-lambda-package-instance-source.py')
require=C.require
CTOR_RULE='normal-lambda-public-reference-constructor-v1'
SCALAR_RULE='normal-lambda-boxed-static-scalar-v1'
PRIVATE_NEST_RULE='normal-lambda-private-nest-instance-reference-v1'


def project(function,changes,globals_):
    original=inspect.getsource(function);text=original
    for before,after in changes:
        require(text.count(before)==1,'Exact original eligibility seam required');text=text.replace(before,after,1)
    inverse=text
    for before,after in reversed(changes):
        require(inverse.count(after)==1,'Unique eligibility inverse required');inverse=inverse.replace(after,before,1)
    require(inverse==original,'Whole original eligibility function inverse required')
    namespace=dict(function.__globals__,**globals_);exec(compile(text,str(Path(__file__).resolve()),'exec'),namespace)
    return namespace[function.__name__],dict(original_function_SHA256=hashlib.sha256(original.encode()).hexdigest(),
        projected_function_SHA256=hashlib.sha256(text.encode()).hexdigest(),whole_original_function_inverse=True,
        edits=[dict(before=a,after=b)for a,b in changes])


def ordinary_constructor(sources,cls,member):
    require(member['access']&7==1, 'Public concrete original Java constructor required')
    return constructor_declaration(sources,cls,member)


def constructor_declaration(sources,cls,member):
    """Check the original constructor bytes after the caller has proved access."""
    require(member['name']=='<init>'and member['code_sha256']and not member['access']&(8|0x100|0x400),
        'Concrete original Java constructor required')
    blob=PUBLIC.S.original_class(sources.summary,cls)if cls['origin']['source_id'].startswith('jdk:')else None
    if blob is None:
        blob=C.archive_class(sources,cls)
    require(hashlib.sha256(blob).hexdigest()==cls['origin']['sha256'],'Original constructor Class changed')
    owner,methods=C.module('verify-batch-frames').original_methods(blob)
    decl,=[m for m in methods if(m['name'],m['descriptor'])==(member['name'],member['descriptor'])]
    require(owner==cls['name']and decl['access']==member['access']and 'Ljdk/internal/reflect/CallerSensitive;'not in decl['annotations'],
        'Original constructor declaration/annotations differ')
    require(not cls['access']&(0x200|0x400|0x2000|0x4000|0x8000),'Concrete ordinary allocation Class required')
    return dict(annotations=sorted(decl['annotations']),CallerSensitive=False,signature_polymorphic=False,class_sha256=cls['origin']['sha256'],
        annotation_source='original_Class_RuntimeVisibleAnnotations',parser='verify-batch-frames.original_methods')


_receiver="""    declared_args,target_result=P.signature(implementation['descriptor'])
    target_args=['L'+implementation['owner']+';']+declared_args"""
_capture="""    receiver=captures[0] if captures else dynamic_args[0]
    require(sources.assignable(loader,receiver,target_args[0]),'instance_receiver_subtype_required')
    require(captures[1:]==target_args[1:len(captures)] if captures else True,'exact_nonreceiver_capture_types_required')"""
_ctor,CTOR_SOURCE_INVERSE=project(PUBLIC.instance_site,[
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
     "require(implementation['reference_kind']==8 and implementation['name']=='<init>'and implementation['interface']is False,'Original REF8 constructor required')"),
    ("require((implementation['reference_kind']==9)==implementation['interface'],'instance_reference_kind_and_member_tag_differ')","require(not captures,'Zero-capture constructor Function required')"),
    (_receiver,"    declared_args,constructor_result=P.signature(implementation['descriptor'])\n    require(constructor_result=='V','Original constructor returns void')\n    target_args=declared_args;target_result='L'+implementation['owner']+';'"),
    (_capture,"    require(not captures and len(declared_args)>0,'Public reference-argument constructor required')"),
    ('ordinary_target=ordinary_instance_target(sources,target_cls,target_member)','ordinary_target=ordinary_constructor(sources,target_cls,target_member)')],
    dict(RULE=CTOR_RULE,ordinary_constructor=ordinary_constructor))


WRAPPERS={'B':('java/lang/Byte','byteValue'),'I':('java/lang/Integer','intValue')}
def adapter_shape(sources,loader,captures,sam,dynamic,target,target_result,dynamic_result):
    require(not captures and len(sam)==len(dynamic)==len(target)==1 and C.reference(sam[0])and C.reference(dynamic[0]),
        'One zero-capture reference Function argument required')
    require(target[0]in WRAPPERS and dynamic[0]=='L'+WRAPPERS[target[0]][0]+';','Exact Byte/Integer unboxing required')
    require(target_result=='I'and dynamic_result=='Ljava/lang/Integer;'or C.reference(target_result)and C.reference(dynamic_result),
        'Only exact Integer result boxing or reference result supported')
    return True


def scalar_boundary(sources,host,target,member,args,result,interface):
    return MODULE._public_static_boundary(sources,host,target,member,[t for t in args if C.reference(t)],result,interface)


_scalar,SCALAR_SOURCE_INVERSE=project(MODULE._cross_source_static_site,[
    ("require(all(reference(v) for v in captures+sam_args+dynamic_args+target_args),'reference_parameters_only')",
     "require(all(reference(v)for v in captures+sam_args+dynamic_args),'Reference SAM/captures required')\n    adapter_shape(sources,loader,captures,sam_args,dynamic_args,target_args,target_result,dynamic_result)"),
    ("require(all(sources.assignable(loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),\n        'instantiated_argument_must_widen_to_implementation')",
     "require(adapter_shape(sources,loader,captures,sam_args,dynamic_args,target_args,target_result,dynamic_result),'Exact scalar adapter required')"),
    ("require(reference(target_result),'boxing_result_deferred')","require(reference(target_result)or target_result=='I'and dynamic_result=='Ljava/lang/Integer;','Exact result boxing required')"),
    ('boundary=_public_static_boundary(sources,cls,target_cls,target_member,target_args,target_result,interface)',
     'boundary=scalar_boundary(sources,cls,target_cls,target_member,target_args,target_result,interface)')],
    dict(RULE=SCALAR_RULE,adapter_shape=adapter_shape,scalar_boundary=scalar_boundary))

def private_nest_access(sources,host,target):
    package=PACKAGE.runtime_package_access(sources,host,target)
    def nest(cls):
        raw=sources.raw(cls);attributes=[data for name,data in raw.attrs if name=='NestHost']
        require(len(attributes)<=1 and (not attributes or len(attributes[0])==2),'Original NestHost attribute required')
        root=sources.lookup(cls['origin']['loader'],raw.class_name(struct.unpack('>H',attributes[0])[0]))if attributes else cls
        require(root is not None and not any(name=='NestHost'for name,data in sources.raw(root).attrs),'Canonical original nest host required')
        members=[data for name,data in sources.raw(root).attrs if name=='NestMembers'];require(len(members)<=1,'Unique original NestMembers attribute required')
        names=[]
        if members:
            data=members[0];count=struct.unpack_from('>H',data)[0];require(len(data)==2+count*2,'Whole original NestMembers attribute required')
            names=[sources.raw(root).class_name(struct.unpack_from('>H',data,2+i*2)[0])for i in range(count)]
            require(len(set(names))==len(names),'Unique original nest members required')
        require(cls['id']==root['id']or cls['name']in names,'Original reciprocal nest membership required')
        return root
    a,b=nest(host),nest(target);require(a==b,'Private implementation requires identical original nest host')
    return dict(package,original_nest_host=dict(class_id=a['id'],name=a['name'],origin=a['origin']),
        lookup_host=host['id'],declaring_class=target['id'],private_non_overridable=True,hidden_NESTMATE_required=True,
        raw_NestHost_invented=False)


_private_nest,PRIVATE_NEST_SOURCE_INVERSE=project(PUBLIC.instance_site,[
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
     "require(implementation['reference_kind']==5,'Original nestmate REF5 required')"),
    ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n        'public_original_declared_instance_target_required')",
     "require(target_member['access']&7==2 and not target_member['access']&(8|0x500)and target_member['code_sha256'],'Original concrete private nestmate method required')"),
    ('module_access=public_module_access(sources,cls,target_cls)','module_access=private_nest_access(sources,cls,target_cls)')],
    dict(RULE=PRIVATE_NEST_RULE,private_nest_access=private_nest_access))


def scalar_site(sources,host,constant):
    plan=_scalar(sources,host,constant);loader=host['origin']['loader'];primitive=plan['implementation_arguments'][0];owner,name=WRAPPERS[primitive]
    wrapper=sources.lookup(loader,owner);require(wrapper is not None and wrapper['access']&0x10 and wrapper['origin']['source_id']=='jdk:java.base',
        'Original final bootstrap wrapper required')
    unbox=C.source_member(sources,wrapper,name,'()'+primitive)
    require(unbox['access']&7==1 and not unbox['access']&(8|0x100|0x400)and unbox['code_sha256'],'Original concrete unboxing method required')
    unbox_proof=PUBLIC.ordinary_instance_target(sources,wrapper,unbox)
    box=None;box_proof=None
    if plan['implementation_result']=='I':
        integer=sources.lookup(loader,'java/lang/Integer');box=C.source_member(sources,integer,'valueOf','(I)Ljava/lang/Integer;')
        require(box['access']&9==9 and not box['access']&(0x100|0x400)and box['code_sha256'],'Original concrete Integer.valueOf required')
        box_proof=PUBLIC.ordinary_instance_target(sources,integer,box)
    plan['scalar_adapter']=dict(unbox=unbox,unbox_annotations=unbox_proof,box=box,box_annotations=box_proof,
        wrapper_final=True,null_unboxing_throws=True,numeric_widening=False,primitive=primitive,
        module_access=PUBLIC.public_module_access(sources,host,wrapper),
        loader_constraints=PUBLIC.reference_loader_constraints(sources,host,wrapper,['L'+owner+';'],'L'+owner+';'))
    return plan


def site(sources,host,constant):
    raw=sources.raw(host);tag,(bootstrap,_)=raw.cp[constant];require(tag==18,'Original InvokeDynamic required');_,args=raw.bootstraps[bootstrap]
    require(len(args)==3,'Standard three-constant metafactory required');impl=C.handle(raw,args[1]);kind=impl['reference_kind']
    if kind==8:
        plan=_ctor(sources,host,constant)
        require(sources.assignable(host['origin']['loader'],plan['implementation_result'],plan['instantiated_result']),
            'New constructor object must widen to instantiated result')
        plan['invocation']=dict(reference_kind=8,opcode=183,allocation_opcode=187,
            receiver_source='new_original_target_object',declared_arguments=plan['implementation_arguments'],
            effective_arguments=['L'+impl['owner']+';']+plan['implementation_arguments'],
            declaring_owner_initialization_requested=True,direct_declared_Java_body_required=False,
            exact_original_normal_member_entry_required=True,virtual_override_selection_required=False,
            result_source='allocated_object_not_void_constructor_result')
        plan['access_proof']='public_original_constructor_with_original_module_and_loader_identity'
        return plan
    if kind==6:
        params,result=C.P.signature(impl['descriptor'])
        if any(not C.reference(t)for t in params)or result in ('B','C','S','I','J','F','D','Z'):return scalar_site(sources,host,constant)
        return MODULE.site(sources,host,constant)
    if kind in (5,9):
        target=sources.lookup(host['origin']['loader'],impl['owner']);member=C.source_member(sources,target,impl['name'],impl['descriptor'])
        if target['access']&1 and member['access']&1:return PUBLIC.site(sources,host,constant)
        if member['access']&2:
            plan=_private_nest(sources,host,constant)
            plan['invocation'].update(exact_original_normal_member_entry_required=True,virtual_override_selection_required=False)
            plan['access_proof']='private_original_member_with_reciprocal_original_nest_and_runtime_package_identity'
            return plan
        return PACKAGE.site(sources,host,constant)
    require(False,'Initializer handle kind not supported')


def generated_class(plan):
    if plan['rule']not in (CTOR_RULE,SCALAR_RULE):
        return PACKAGE.generated_class(plan)if plan['rule']==PACKAGE.RULE else PUBLIC.generated_class(plan)
    require(not plan['captures']and all(C.reference(t)for t in plan['sam_arguments']+plan['instantiated_arguments']),
        'Zero-capture reference SAM Class required')
    p=C.Pool();this=p.cls(plan['generated_name']);parent=p.cls('java/lang/Object');interface=p.cls(plan['interface']['name']);code_name=p.utf('Code')
    def ref(code,op,index):code.extend(bytes([op])+struct.pack('>H',index))
    def invoke(code,opcode,member):ref(code,opcode,p.member(10,member['owner'],member['name'],member['descriptor']))
    ctor=bytearray([42]);invoke(ctor,183,dict(owner='java/lang/Object',name='<init>',descriptor='()V'));ctor.append(177)
    factory=bytearray();ref(factory,187,this);factory.append(89);invoke(factory,183,dict(owner=plan['generated_name'],name='<init>',descriptor='()V'));factory.append(176)
    sam=bytearray();impl=plan['implementation']
    if plan['rule']==CTOR_RULE:ref(sam,187,p.cls(impl['owner']));sam.append(89)
    for i,(erased,instantiated)in enumerate(zip(plan['sam_arguments'],plan['instantiated_arguments'])):
        sam.extend([25,i+1])
        if erased!=instantiated:ref(sam,192,p.cls(instantiated if instantiated.startswith('[')else instantiated[1:-1]))
    if plan['rule']==CTOR_RULE:invoke(sam,183,impl)
    else:
        adapter=plan['scalar_adapter'];invoke(sam,182,adapter['unbox']);invoke(sam,184,impl)
        if adapter['box']is not None:invoke(sam,184,adapter['box'])
    sam.append(176)
    methods=[(0x1002,p.utf('<init>'),p.utf('()V'),1,ctor),(0x1009,p.utf('$capture'),p.utf(plan['factory_descriptor']),0,factory),
        (0x1011,p.utf(plan['sam_name']),p.utf(plan['sam_descriptor']),len(plan['sam_arguments'])+1,sam)]
    blob=bytearray(b'\xca\xfe\xba\xbe\0\0\0A')+struct.pack('>H',len(p.entries)+1)+b''.join(p.entries)+struct.pack('>6H',0x1030,this,parent,1,interface,0)+struct.pack('>H',3)
    for flags,name,descriptor,locals_,code in methods:
        blob+=struct.pack('>5HIHHI',flags,name,descriptor,1,code_name,len(code)+12,64,locals_,len(code))+code+b'\0\0\0\0'
    return bytes(blob+b'\0\0')


def discover(sources,host,method_id,trigger):
    raw=sources.raw(host);method=dict(zip(host['method_ids'],raw.methods)).get(method_id);require(method is not None,'Exact original method required');code=raw.code(method)
    require(code is not None,'Concrete original method required');contracts=[];other=[]
    for op in C.I.stream(code['bytes']):
        if op['opcode']!=186:continue
        constant=op['operand']['Constant'];symbol=raw.symbol(constant)['InvokeDynamic']
        if symbol['bootstrap']['owner']!=C.BOOTSTRAP:other.append(dict(PC=op['pc'],CP=constant,symbol=symbol));continue
        plan=site(sources,host,constant)
        require(plan['source_instruction']==dict(method=method_id,name=method['name'],descriptor=method['descriptor'],pc=op['pc'],
            code_sha256=hashlib.sha256(code['bytes']).hexdigest())and not plan['captures'],'Exact original zero-capture initializer site required')
        contracts.append(plan)
    require(any(p['constant']==trigger for p in contracts),'Exact original trigger must be present')
    require(len({p['binding_label']for p in contracts})==len(contracts),'Shared initializer CP requires separate provenance')
    return dict(verified=True,host=copy.deepcopy(host),method_id=method_id,trigger=trigger,contracts=contracts,other_dynamic_sites=other,
        original_Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),Code_emitted=False,dependencies_selected=False,identities_allocated=False,full_game_ready=False)


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,'Complete original initializer contract differs')
    return True
