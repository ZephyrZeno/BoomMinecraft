"""Add public cross-source reference factories without changing earlier rules.

The frozen module API owns access, annotations, JPMS and loader constraints.
The existing Class writer emits the actual argument/result checkcasts. This
profile admits reference-only static calls, including all shared CP occurrences.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

INVENTORY=load('module_cohort_preserved_inventory','normal-lambda-static-inventory-source.py')
F=INVENTORY.F
C,H,E=F.C,F.H,F.E
M=H.MODULE
require=C.require
SHARED_RULE='normal-lambda-public-static-module-shared-reference-v1'
_shared,SHARED_SOURCE_INVERSE=H.project(M._cross_source_static_site,[
    ("require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')",
     "require(len(occurrences)>1,'Actual shared cross-source CP required')"),
    ('source_instruction=occurrences[0],binding_label=',
     'source_instruction=occurrences[0],source_instructions=occurrences,binding_label=')],dict(RULE=SHARED_RULE))


def module_domain(plan):
    return (plan['rule']in(M.RULE,SHARED_RULE)and plan['implementation']['reference_kind']==6 and
        all(C.reference(t)for t in plan['captures']+plan['sam_arguments']+plan['instantiated_arguments']+plan['implementation_arguments'])and
        all(C.reference(plan[k])for k in('sam_result','instantiated_result','implementation_result'))and
        len(plan['captures'])<=15 and len(plan['sam_arguments'])<=15 and len(plan['implementation_arguments'])<=16 and
        plan['ordinary_target']['CallerSensitive']is False and plan['ordinary_target']['signature_polymorphic']is False)


def domain(plan):
    return F.domain(plan)or module_domain(plan)


def site(sources,host,constant):
    # Validate protocol tags before the frozen module parser unpacks constants.
    raw=sources.raw(host)
    require(type(constant)is int and 0<constant<len(raw.cp)and raw.cp[constant]is not None and raw.cp[constant][0]==18,
        'Original InvokeDynamic constant required')
    bootstrap,_=raw.cp[constant][1];handle,args=raw.bootstraps[bootstrap]
    require(raw.cp[handle]is not None and raw.cp[handle][0]==15,'Original bootstrap MethodHandle required')
    bsm=C.handle(raw,handle)
    require((bsm['reference_kind'],bsm['owner'],bsm['name'],bsm['descriptor'],bsm['interface'])==
        (6,C.BOOTSTRAP,'metafactory',C.DESCRIPTOR,False),'exact_standard_metafactory_required')
    require(len(args)==3 and all(0<i<len(raw.cp)and raw.cp[i]is not None for i in args)and
        tuple(raw.cp[i][0]for i in args)==(16,15,16),'Standard MethodType/Handle/MethodType constants required')
    impl=C.handle(raw,args[1]);require(impl['reference_kind']==6,'Original static handle required')
    target=sources.lookup(host['origin']['loader'],impl['owner']);require(target is not None,'implementation_class_required')
    if M.CLOCK.handle(impl) or target['origin']['source_id']==host['origin']['source_id']:
        return INVENTORY.site(sources,host,constant)
    rows=F.X.occurrences(sources,host,constant)
    plan=_shared(sources,host,constant)if len(rows)>1 else M.site(sources,host,constant)
    require(module_domain(plan),'Public cross-source reference-only static domain required')
    require(instructions(plan)==rows,'Complete original cross-source CP occurrences required')
    return plan


def instructions(plan):
    if plan['rule']not in(M.RULE,SHARED_RULE):return F.instructions(plan)
    rows=plan.get('source_instructions')
    if rows is None:
        require(plan['rule']==M.RULE,'Shared module contract requires all original instructions');return[plan['source_instruction']]
    require(plan['rule']==SHARED_RULE and len(rows)>1 and rows[0]==plan['source_instruction']and
        len({(r['method'],r['pc'])for r in rows})==len(rows),'Complete shared module occurrences required')
    return rows


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,
        'Complete original public module contract differs')
    require(instructions(plan)==F.X.occurrences(sources,sources.classes[plan['host']['class_id']],plan['constant']),
        'All original public module instructions required')
    return True


def instruction_origin(plan):
    if plan['rule']not in(M.RULE,SHARED_RULE):return F.instruction_origin(plan)
    rows=instructions(plan);p=rows[0];out=dict(host_method=p['method'],host_Code_sha256=p['code_sha256'],site=plan['constant'],pc=p['pc'])
    if len(rows)>1:out['host_instructions']=[dict(r)for r in rows]
    return out


def generated_class(plan):
    if plan['rule']not in(M.RULE,SHARED_RULE):return F.generated_class(plan)
    require(module_domain(plan),'Qualified public module Class program required');instructions(plan)
    return M.generated_class(plan)


capture_layout=F.capture_layout
