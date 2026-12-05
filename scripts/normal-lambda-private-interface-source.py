"""Original own-private interface REF9 Lambda contracts and Class bytes.

The existing public instance rule keeps its original eligibility. This separate
profile proves an original lookup interface's concrete private declaration;
JVMS 5.4.6 selects that declaration without searching receiver overrides.
Reference captures/arguments and exact or discarded results retain the normal
Class writer. Runtime identities, roots and actual graph admission are separate.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


PUBLIC=load('private_interface_public_source','normal-lambda-instance-source.py')
H=load('private_interface_source_projection','normal-lambda-initializer-source.py')
C=PUBLIC.C
require=C.require
RULE='normal-lambda-own-private-interface-reference-v1'
POLICY=dict(original_handle_kind=9,invocation_opcode=185,own_original_lookup_interface=True,
    private_concrete_nonstatic_only=True,hidden_nestmate=True,reference_captures_and_arguments=True,
    exact_primitive_or_reference_results=True,discard_result_for_void=True,boxing=False,
    original_Java_Code_modified=False,virtual_override_selection_required=False,
    native_or_game_admission=False)


def private_target(sources,host,target,member):
    require(host['id']==target['id']and host['name']==target['name']and host['origin']==target['origin'],
        'Private interface implementation must be declared by the original lookup host')
    require(host['access']&0x200 and target['access']&0x200 and not host['origin'].get('generated'),
        'Original lookup and declaring interface required')
    require(member['class_id']==host['id']and member['owner']==host['name']and member['class_sha256']==host['origin']['sha256'],
        'Exact original private interface declaration required')
    require(member['access']&7==2 and not member['access']&(8|0x100|0x400)and member['code_sha256']and not member['name'].startswith('<'),
        'Concrete private nonstatic ordinary Java interface method required')
    return PUBLIC.ordinary_instance_target(sources,target,member)


_site,SOURCE_INVERSE=H.project(PUBLIC.instance_site,[
    ("require(implementation['reference_kind'] in (5,9),'public_virtual_or_interface_implementation_required')",
     "require(implementation['reference_kind']==9 and implementation['interface']is True,'Original private interface REF9 required')"),
    ("require(not target_member['access']&8 and target_member['access']&1 and target_cls['access']&1,\n        'public_original_declared_instance_target_required')",
     "require(target_member['access']&7==2,'Private interface member required')"),
    ('ordinary_target=ordinary_instance_target(sources,target_cls,target_member)',
     'ordinary_target=private_target(sources,cls,target_cls,target_member)')],dict(RULE=RULE,private_target=private_target))


def site(sources,host,constant):
    require(type(constant)is int and 0<constant<len(sources.raw(host).cp),'Original positive CP index required')
    plan=_site(sources,host,constant)
    plan['private_access']=dict(lookup_host=copy.deepcopy(host),declaring_Class=copy.deepcopy(host['origin']),
        target_method=plan['implementation_member']['method'],hidden_nestmate=True,STRONG=True,
        raw_NestHost_invented=False,private_method_non_overridable=True,
        method_selection_spec='https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6')
    plan['invocation'].update(exact_original_normal_member_entry_required=True,virtual_override_selection_required=False)
    plan['access_proof']='same_original_lookup_interface_hidden_nestmate_private_non_overridable'
    return plan


def verify_contract(sources,plan):
    require(plan.get('rule')==RULE and site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,
        'Complete original private interface Class/Code/CP/access contract differs')
    return True


def generated_class(plan):
    require(plan['rule']==RULE and plan['implementation']['reference_kind']==9 and plan['implementation']['interface']is True,
        'Qualified private interface REF9 Class writer required')
    return PUBLIC.generated_class(plan)


def discover(sources,prefix,namespace,class_id,method_id,trigger):
    """Find the whole original host's own-private REF9 cohort, not just its stop."""
    require(type(class_id)is int and 0<=class_id<len(sources.classes),'Original Class identity required')
    require(sources.base==prefix['base'],'Exact original source batch required')
    host=sources.classes[class_id];raw=sources.raw(host)
    require(type(method_id)is int and method_id in host['method_ids'],'Original declared trigger method required')
    require(type(trigger)is int and 0<trigger<len(raw.cp),'Original positive trigger CP required')
    retained={g['contract']['binding_label']:g['contract']for g in prefix['generated']+namespace.get('all_normal_additions',[])+namespace.get('all_slots',[])if 'contract'in g}
    pending=[];provided=[];other=[];deferred=[];seen=set();trigger_plan=None
    for uid,method in zip(host['method_ids'],raw.methods):
        code=raw.code(method)
        if code is None:continue
        for op in C.I.stream(code['bytes']):
            if op['opcode']!=186:continue
            cp=op['operand']['Constant'];symbol=raw.symbol(cp)['InvokeDynamic']
            if cp in seen:continue
            seen.add(cp)
            if symbol['bootstrap']['owner']!=C.BOOTSTRAP:
                other.append(dict(method=uid,PC=op['pc'],CP=cp,symbol=symbol));continue
            _,(bsm,_)=raw.cp[cp];_,args=raw.bootstraps[bsm]
            require(len(args)==3,'Original standard metafactory arguments required')
            impl=C.handle(raw,args[1]);target=sources.lookup(host['origin']['loader'],impl['owner'])
            member=C.source_member(sources,target,impl['name'],impl['descriptor'])if target else None
            if impl['reference_kind']!=9 or not impl['interface']or member is None or not member['access']&2:
                other.append(dict(method=uid,PC=op['pc'],CP=cp,symbol=symbol));continue
            try:plan=site(sources,host,cp)
            except ValueError as error:
                deferred.append(dict(method=uid,PC=op['pc'],CP=cp,reason=str(error),symbol=symbol))
                if(uid,cp)==(method_id,trigger):raise
                continue
            if plan['binding_label']in retained:
                require(retained[plan['binding_label']]==plan,'Retained private interface contract changed');provided.append(plan)
            else:pending.append(plan)
            if(uid,cp)==(method_id,trigger):trigger_plan=plan
    require(trigger_plan is not None and trigger_plan in pending,'Original trigger must be an unprovided qualified site')
    pending.sort(key=lambda p:p['constant'])
    return dict(verified=True,scope='whole_original_host_own_private_interface_reference_cohort',host=copy.deepcopy(host),
        trigger=dict(method=method_id,CP=trigger,PC=trigger_plan['source_instruction']['pc']),contracts=pending,retained_contracts=provided,
        requests=[[class_id,p['constant']]for p in pending],other_dynamic_sites=other,deferred_private_sites=deferred,
        implementation_method_requests=[p['implementation_member']for p in pending],identities_allocated=False,Code_emitted=False,full_game_ready=False)
