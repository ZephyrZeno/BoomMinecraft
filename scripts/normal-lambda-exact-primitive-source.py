"""Original ordinary-static Lambda source API with exact primitive types.

primitive_site(sources, host, CP) validates original Class/Code/bootstrap/SAM,
access, fixed loader/module identity and annotations. Reference subtype/cast
rules are preserved. Primitive captures and arguments require exact Z/B/C/S/I/J/F/D
descriptor identity; boxing, unboxing and numeric conversions are deferred.
The existing static source-domain and private access boundaries remain intact.
CallerSensitive and signature-polymorphic targets require separate semantics.

generated_class(checked_plan) is a pure automatic Class serializer; category2 J/D
locals consume two JVM slots. capture_layout returns ABI2 reference-prefix and
aligned scalar offsets without reordering declaration/argument indexes.
This source support does not imply native support for every primitive shape.

Append callers own prefix records/policies/IDs and must preserve their existing
proofs. New rules cannot reclassify an old prefix or relabel an old receipt.
Loader replacement or original Class transformation requires source revalidation.
No dynamic loading/unloading or arbitrary transformed-class acceptance is proved.
This module writes no files, starts no process and admits no native runtime.
"""
import hashlib
import importlib.util
from pathlib import Path
import struct

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

C=load('primitive_original_static_source',ROOT/'scripts/normal-lambda-source.py')
INSTANCE=load('primitive_original_annotation_module_loader_predicates',ROOT/'scripts/normal-lambda-instance-source.py')
S,I,P=C.S,C.I,C.P
require,reference,handle,method_type,source_member=C.require,C.reference,C.handle,C.method_type,C.source_member
BOOTSTRAP,DESCRIPTOR,MARKER,Pool=C.BOOTSTRAP,C.DESCRIPTOR,C.MARKER,C.Pool
RULE='normal-lambda-static-exact-primitive-v1'
SCALARS={'Z':1,'B':1,'C':2,'S':2,'I':4,'J':8,'F':4,'D':8}
POLICY=dict(schema='exact-original-static-primitive-eligibility-v1',implementation_handle_kinds=[6],
    original_static_same_source_boundary_preserved=True,exact_primitive_types=list(SCALARS),
    primitive_capture_and_SAM_argument_types_exact=True,primitive_result_exact_or_discard=True,
    reference_subtype_and_cast_rules_preserved=True,boxing=False,numeric_conversions=False,
    same_original_module_loader_identity_required=True,CallerSensitive_targets=False,
    signature_polymorphic_targets=False,original_Java_Code_modified=False,
    capture_layout='ABI2_reference_prefix_then_naturally_aligned_scalar_width_groups',
    generated_Class_backend_generic=True,native_admission_complete=False)

def slots(descriptors):return sum(2 if t in ('J','D') else 1 for t in descriptors)

def load_opcode(descriptor):
    if reference(descriptor):return 0x19
    require(descriptor in SCALARS,'unsupported_primitive_descriptor')
    return {'J':0x16,'F':0x17,'D':0x18}.get(descriptor,0x15)

def adaptable(sources,loader,left,right):
    if reference(left) and reference(right):return sources.assignable(loader,left,right)
    require(left in SCALARS and right in SCALARS,'boxing_or_reference_primitive_adaptation_deferred')
    return left==right

def parameter_boundary(captures,sam,dynamic,target):
    require(all(reference(t) or t in SCALARS for t in captures+sam+dynamic+target),'unsupported_parameter_type')
    require(any(t in SCALARS for t in captures+sam+dynamic+target),'new_primitive_rule_requires_primitive_parameters_or_capture')

def ordinary_static_boundary(sources,host,target,member,interface,args,result):
    require(host['origin']['source_id']==target['origin']['source_id'],'original_static_source_domain_required')
    require(not host['origin'].get('generated') and not target['origin'].get('generated'),'original_host_and_target_required')
    keys=sources.summary['class_literals']['loader_keys']
    require(all(cls['origin']['loader'] in keys for cls in (host,target,interface)),'original_fixed_loader_domain_required')
    ordinary=INSTANCE.ordinary_instance_target(sources,target,member)
    target_access=INSTANCE.public_module_access(sources,host,target)
    interface_access=INSTANCE.public_module_access(sources,host,interface)
    constraints=INSTANCE.reference_loader_constraints(sources,host,target,[t for t in args if reference(t)],result)
    return dict(ordinary_target=ordinary,target_module_access=target_access,
        interface_module_access=interface_access,reference_loader_constraints=constraints)

def capture_layout(captures):
    require(all(reference(t) or t in SCALARS for t in captures),'unsupported_capture_descriptor')
    width=lambda t:8 if reference(t) else SCALARS[t]
    order=sorted(range(len(captures)),key=lambda i:(not reference(captures[i]),-width(captures[i])))
    fields={};cursor=0
    for i in order:
        size=width(captures[i]);cursor=(cursor+size-1)&~(size-1)
        fields[i]=dict(index=i,name='c'+str(i),descriptor=captures[i],offset=cursor,reference=reference(captures[i]),storage_bytes=size)
        cursor+=size
    return dict(abi=2,payload_bytes=cursor,reference_prefix=sum(reference(t) for t in captures),
        fields=[fields[i] for i in range(len(captures))],physical_field_order=order)

def initializer_signature(arguments, result):
    """Allow exact scalar predicates and actions with at least one typed scalar."""
    if not 1 <= len(arguments) <= 15:
        return False
    if result == 'Z':
        return all(t in ('I', 'Z') for t in arguments)
    return (result == 'V' and any(t in ('I', 'Z') for t in arguments)
            and all(reference(t) or t in ('I', 'Z') for t in arguments))


def reference_initializer_signature(arguments, result):
    """An exact reference SAM can also be made in a static helper of its interface."""
    return (1 <= len(arguments) <= 15 and reference(result)
            and all(reference(t) for t in arguments))


def _host_initializer(sources, host, interface, initializers, occurrence, *, factory=None):
    """The active interface need not be initialized to construct an implementing class.

    Only superinterfaces declaring default methods are initialized with a class.
    Restrict this case to the same interface, with no defaults or other initializers.
    Static invocation of the implementation still uses the ordinary class ensure.
    """
    require(host == interface and initializers == [host['id']] and host['access'] & 0x200,
            'SAM_interface_initializer_deferred')
    member = source_member(sources, host, '<clinit>', '()V')
    caller = member if factory is None else factory
    require(member['access'] & 0x508 == 8 and member['code_sha256']
            and caller['access'] & 0x508 == 8 and caller['code_sha256']
            and (occurrence['method'], occurrence['name'], occurrence['descriptor'], occurrence['code_sha256'])
            == (caller['method'], caller['name'], caller['descriptor'], caller['code_sha256']),
            'factory_must_be_in_host_interface_static_code')
    for ident in sorted({host['id'], *sources.types[host['id']]['ancestors']}):
        parent = sources.classes[ident]
        if parent['access'] & 0x200:
            require(not any(m['name'] not in ('<init>', '<clinit>') and not m['access'] & 0x40a
                            for m in sources.raw(parent).methods),
                    'SAM_default_method_initialization_deferred')
    return member


def primitive_site(sources,cls,constant,*,allow_host_initializer=False,allow_scalar_result_only=False):
    raw=sources.raw(cls);loader=cls['origin']['loader']
    require(not cls['origin'].get('generated'),'original_host_required')
    tag,(bootstrap,nt)=raw.cp[constant];require(tag==18,'InvokeDynamic_constant_required')
    tag,(name,descriptor)=raw.cp[nt];require(tag==12,'source_NameAndType_required')
    name,descriptor=raw.text(name),raw.text(descriptor)
    require(name not in ('$capture','<init>','<clinit>'),'reserved_generated_method_name_collision')
    target,args=raw.bootstraps[bootstrap];bsm=handle(raw,target)
    require((bsm['reference_kind'],bsm['owner'],bsm['name'],bsm['descriptor'],bsm['interface'])==
        (6,BOOTSTRAP,'metafactory',DESCRIPTOR,False),'exact_standard_metafactory_required')
    require(len(args)==3,'standard_metafactory_three_constants_required')
    captures,result=P.signature(descriptor)
    require(result.startswith('L'),'factory_must_return_interface')
    interface=sources.lookup(loader,result[1:-1]);require(interface is not None and interface['access']&0x200,'functional_interface_required')
    require(not interface['access']&0x2000 and not any(n=='PermittedSubclasses' for n,_ in sources.raw(interface).attrs),
        'annotation_or_sealed_functional_interface_deferred')
    require(interface['access']&1 or (interface['origin']['loader']==loader and interface['name'].rpartition('/')[0]==cls['name'].rpartition('/')[0]),
        'functional_interface_access_deferred')
    sam=method_type(raw,args[0]);dynamic=method_type(raw,args[2]);implementation=handle(raw,args[1])
    require(implementation['reference_kind']==6,'static_direct_implementation_required')
    sam_args,sam_result=P.signature(sam);dynamic_args,dynamic_result=P.signature(dynamic)
    target_args,target_result=P.signature(implementation['descriptor'])
    require(len(sam_args)==len(dynamic_args) and len(captures)+len(dynamic_args)==len(target_args),'capture_SAM_target_arity')
    require(len(captures)<=15 and len(sam_args)<=15 and len(target_args)<=16,'normal_value_ABI_capacity')
    # A Predicate or a supplier may have its only primitive at the return
    # boundary. Preserve the existing parameter policy for other profiles.
    reference_factory = (allow_host_initializer and cls == interface and not captures
                         and implementation['interface'] and implementation['owner'] == cls['name']
                         and sam == dynamic == implementation['descriptor']
                         and reference_initializer_signature(sam_args, sam_result))
    if not reference_factory and not (allow_scalar_result_only and sam_result==dynamic_result==target_result
            and sam_result in ('I','Z')
            and all(reference(t) for t in captures+sam_args+dynamic_args+target_args)):
        parameter_boundary(captures,sam_args,dynamic_args,target_args)
    require(captures==target_args[:len(captures)],'exact_static_capture_types_required')
    require(all(adaptable(sources,loader,t,u) for u,t in zip(sam_args,dynamic_args)),'instantiated_argument_subtype_required')
    require(all(adaptable(sources,loader,t,a) for t,a in zip(dynamic_args,target_args[len(captures):])),
        'instantiated_argument_must_widen_to_implementation')
    if reference(sam_result):
        require(reference(dynamic_result) and sources.assignable(loader,dynamic_result,sam_result),'instantiated_result_subtype_required')
        require(reference(target_result),'boxing_result_deferred')
    else:
        require(sam_result==dynamic_result,'primitive_result_adaptation_deferred')
        require(dynamic_result=='V' or target_result==dynamic_result,'primitive_result_exact_or_void_required')
    target_cls=sources.lookup(loader,implementation['owner']);require(target_cls is not None,'implementation_class_required')
    require(bool(target_cls['access']&0x200)==implementation['interface'],'implementation_reference_tag_differs')
    target_member=source_member(sources,target_cls,implementation['name'],implementation['descriptor'])
    require(target_member['access']&8 and not target_member['access']&0x500 and target_member['code_sha256'],
        'concrete_original_static_Java_target_required')
    same_host=target_cls['id']==cls['id']
    same_package=target_cls['origin']['loader']==loader and target_cls['name'].rpartition('/')[0]==cls['name'].rpartition('/')[0]
    require(same_host or not target_member['access']&2,'private_target_requires_same_original_lookup_host')
    require(target_member['access']&1 or same_package,'nonpublic_target_access_deferred')
    require(target_cls['access']&1 or same_package,'nonpublic_implementation_class_access_deferred')
    require(target_cls['origin']['source_id']==cls['origin']['source_id'],'cross_module_access_contract_deferred')
    boundary=ordinary_static_boundary(sources,cls,target_cls,target_member,interface,target_args,target_result)
    bsm_cls=sources.lookup('bootstrap',BOOTSTRAP)
    require(bsm_cls is not None and bsm_cls['origin']['source_id']=='jdk:java.base' and not bsm_cls['origin'].get('generated'),
        'original_bootstrap_metafactory_class_required')
    bsm_member=source_member(sources,bsm_cls,'metafactory',DESCRIPTOR)
    require(bsm_member['access']&0x109==9 and bsm_member['code_sha256'],'original_concrete_bootstrap_required')
    ancestors={interface['id']}|set(sources.types[interface['id']]['ancestors']);abstract=set();initializers=[]
    for ident in sorted(ancestors):
        parent=sources.classes[ident]
        require(parent['name']!='java/io/Serializable','accidental_serialization_deferred')
        parsed=sources.raw(parent)
        for method in parsed.methods:
            if method['name']=='<clinit>':initializers.append(parent['id'])
            if method['access']&0x400 and not method['access']&8:
                abstract.add((method['name'],method['descriptor']))
    require(abstract=={(name,sam)},'single_exact_erased_SAM_required')
    if reference_factory:
        require(initializers == [cls['id']], 'single_host_interface_initializer_required')
    if not allow_host_initializer:
        require(not initializers,'SAM_interface_initializer_deferred')
    occurrences=[]
    for ident,method in zip(cls['method_ids'],raw.methods):
        body=raw.code(method)
        if body:
            for op in I.stream(body['bytes']):
                if op['opcode']==0xba and op['operand']['Constant']==constant:
                    occurrences.append(dict(method=ident,name=method['name'],descriptor=method['descriptor'],pc=op['pc'],
                        code_sha256=hashlib.sha256(body['bytes']).hexdigest()))
    require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')
    extra = {}
    if allow_host_initializer and initializers:
        require(same_host and implementation['interface'] and not captures and sam == dynamic == implementation['descriptor']
                and (initializer_signature(sam_args, sam_result) or reference_factory),
                'SAM_interface_initializer_deferred')
        occurrence = occurrences[0]
        if reference_factory and occurrence['name'] != '<clinit>':
            # Keep the actual factory's Code identity separate from the initializer.
            factory = source_member(sources, cls, occurrence['name'], occurrence['descriptor'])
            require(factory['name'] != '<init>' and factory['method'] != target_member['method'],
                    'distinct_host_static_factory_required')
            extra['host_factory'] = factory
        extra['host_initializer'] = _host_initializer(
            sources, cls, interface, initializers, occurrence, factory=extra.get('host_factory'))
    generated=cls['name']+MARKER+format(constant,'04x')
    require((loader,generated) not in sources.names,'generated_class_name_collision')
    require(all(ord(c)<128 for c in generated+descriptor+name+sam+dynamic+implementation['owner']+implementation['name']+implementation['descriptor']),
        'non_ASCII_class_member_descriptor_encoding_deferred')
    return dict(**extra,schema=1,rule=RULE,host=dict(class_id=cls['id'],name=cls['name'],origin=cls['origin']),constant=constant,
        source_instruction=occurrences[0],binding_label=f"boom_batch_call_{cls['id']}_{constant}_186",
        bootstrap=bsm,bootstrap_member=bsm_member,interface=dict(class_id=interface['id'],name=interface['name'],
            source_sha256=interface['origin']['sha256']),factory_descriptor=descriptor,captures=captures,
        sam_name=name,sam_descriptor=sam,sam_arguments=sam_args,sam_result=sam_result,
        instantiated_descriptor=dynamic,instantiated_arguments=dynamic_args,instantiated_result=dynamic_result,
        implementation=implementation,implementation_member=target_member,implementation_arguments=target_args,
        implementation_result=target_result,generated_name=generated,
        ordinary_target=boundary['ordinary_target'],module_access=boundary['target_module_access'],
        functional_interface_module_access=boundary['interface_module_access'],
        reference_loader_constraints=boundary['reference_loader_constraints'],capture_layout=capture_layout(captures),
        primitive_type_adaptation='exact_descriptor_identity_only',
        access_proof='same_original_lookup_host' if same_host else 'same_locked_module_ordinary_member_access',
        module_identity='inherited_from_original_host_not_generated_source_id',generated_is_original=False,
        original_Java_Code_modified=False,assembled=False,linked=False,executed=False,game_started=False)


def generated_class(plan):
    p=Pool();this=p.cls(plan['generated_name']);parent=p.cls('java/lang/Object');interface=p.cls(plan['interface']['name']);code_name=p.utf('Code')
    def ref(code,op,index):code.extend(bytes([op])+struct.pack('>H',index))
    def load(code,index,descriptor):code.extend([load_opcode(descriptor),index])
    fields=[];refs=[]
    for i,ty in enumerate(plan['captures']):
        name='c'+str(i);fields.append((0x1012,p.utf(name),p.utf(ty)));refs.append(p.member(9,plan['generated_name'],name,ty))
    ctor_desc='('+''.join(plan['captures'])+')V'
    ctor=bytearray([0x2a]);ref(ctor,0xb7,p.member(10,'java/lang/Object','<init>','()V'))
    local=1
    for descriptor,field in zip(plan['captures'],refs):
        ctor.append(0x2a);load(ctor,local,descriptor);ref(ctor,0xb5,field);local+=2 if descriptor in ('J','D') else 1
    ctor.append(0xb1)
    factory=bytearray();ref(factory,0xbb,this);factory.append(0x59)
    local=0
    for descriptor in plan['captures']:
        load(factory,local,descriptor);local+=2 if descriptor in ('J','D') else 1
    ref(factory,0xb7,p.member(10,plan['generated_name'],'<init>',ctor_desc));factory.append(0xb0)
    sam=bytearray()
    for field in refs:sam.append(0x2a);ref(sam,0xb4,field)
    local=1
    for erased,instantiated in zip(plan['sam_arguments'],plan['instantiated_arguments']):
        load(sam,local,erased);local+=2 if erased in ('J','D') else 1
        if erased!=instantiated:ref(sam,0xc0,p.cls(instantiated if instantiated.startswith('[') else instantiated[1:-1]))
    impl=plan['implementation'];ref(sam,0xb8,p.member(11 if impl['interface'] else 10,impl['owner'],impl['name'],impl['descriptor']))
    result,desired=plan['implementation_result'],plan['instantiated_result']
    if desired=='V' and result!='V':sam.append(0x58 if result in ('J','D') else 0x57)
    elif reference(desired) and result!=desired:ref(sam,0xc0,p.cls(desired if desired.startswith('[') else desired[1:-1]))
    sam.append(0xb0 if reference(plan['sam_result']) else {'V':0xb1,'J':0xad,'F':0xae,'D':0xaf}.get(plan['sam_result'],0xac))
    methods=[(0x1002,p.utf('<init>'),p.utf(ctor_desc),slots(plan['captures'])+1,ctor),
        (0x1009,p.utf('$capture'),p.utf(plan['factory_descriptor']),slots(plan['captures']),factory),
        (0x1011,p.utf(plan['sam_name']),p.utf(plan['sam_descriptor']),slots(plan['sam_arguments'])+1,sam)]
    blob=bytearray(b'\xca\xfe\xba\xbe\0\0\0A')+struct.pack('>H',len(p.entries)+1)+b''.join(p.entries)
    blob+=struct.pack('>6H',0x1030,this,parent,1,interface,len(fields))
    for flags,name,desc in fields:blob+=struct.pack('>4H',flags,name,desc,0)
    blob+=struct.pack('>H',len(methods))
    for flags,name,desc,locals_,code in methods:
        blob+=struct.pack('>5HIHHI',flags,name,desc,1,code_name,len(code)+12,64,locals_,len(code))+code+b'\0\0\0\0'
    blob+=b'\0\0';return bytes(blob)
