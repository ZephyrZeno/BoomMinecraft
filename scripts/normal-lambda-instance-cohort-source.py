"""Protocol-checked public REF5/9 inventory over unchanged original contracts."""
from pathlib import Path
import importlib.util,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
BASE=load('instance_cohort_preserved_contracts','normal-lambda-shared-cp-source.py')
C=BASE.C;require=BASE.require


def site(sources,host,constant):
    raw=sources.raw(host)
    require(type(constant)is int and 0<constant<len(raw.cp)and raw.cp[constant]is not None and raw.cp[constant][0]==18,'Original InvokeDynamic constant required')
    bootstrap,_=raw.cp[constant][1];handle,args=raw.bootstraps[bootstrap]
    require(raw.cp[handle]is not None and raw.cp[handle][0]==15,'Original bootstrap MethodHandle required')
    bsm=C.handle(raw,handle)
    require((bsm['reference_kind'],bsm['owner'],bsm['name'],bsm['descriptor'],bsm['interface'])==(6,C.BOOTSTRAP,'metafactory',C.DESCRIPTOR,False),'Exact standard metafactory required')
    require(len(args)==3 and all(0<i<len(raw.cp)and raw.cp[i]is not None for i in args)and tuple(raw.cp[i][0]for i in args)==(16,15,16),'Actual MethodType/Handle/MethodType constants required')
    require(C.handle(raw,args[1])['reference_kind']in(5,9),'Original virtual/interface handle required')
    return BASE.site(sources,host,constant)


def verify_contract(sources,plan):
    require(site(sources,sources.classes[plan['host']['class_id']],plan['constant'])==plan,'Complete original instance contract differs')
    return BASE.verify_contract(sources,plan)


instructions=BASE.instructions
instruction_origin=BASE.instruction_origin
generated_class=BASE.generated_class
record=BASE.record


def selected_callers(sources,contract,selection):
    """Class initialization calls its selected body through the original state."""
    rows=verify_contract(sources,contract);answers=[];funcs=selection['selected_function_sha256'];host=contract['host']
    for row in rows:
        uid=row['method'];expected=dict(class_id=host['class_id'],name=row['name'],descriptor=row['descriptor'],source_sha256=host['origin']['sha256'],code_sha256=row['code_sha256'])
        require(selection['selected_methods'].get(str(uid))==expected,'Every original caller needs exact selected Class/Code identity')
        body='boom_m'+str(uid)+'_body';entry='boom_m'+str(uid)
        require(re.fullmatch('[0-9a-f]{64}',funcs.get(body,''))is not None,'Every original caller needs its selected Java body')
        answer=dict(source_instruction=row,selected_original_method=expected,entry_SHA256=funcs.get(entry),body_SHA256=funcs[body])
        if row['name']=='<clinit>':
            require(row['descriptor']=='()V','Exact original class initializer descriptor required')
            raw=sources.raw(sources.classes[host['class_id']]);method=raw.methods[sources.classes[host['class_id']]['method_ids'].index(uid)]
            require(method['name']=='<clinit>'and method['access']&8,'Original static class initializer required')
            states=[s for s in selection['selected_classes']if s['class_id']==host['class_id']]
            require(len(states)==1 and states[0]['source_sha256']==host['origin']['sha256']and states[0]['diagnostic']is None and states[0]['initializer']==dict(method=uid,code_sha256=row['code_sha256'],assembly_emitted=True),'Original selected class state must invoke this exact initializer body')
            answer.update(invocation_kind='original-Class-initialization-body',original_class_state=states[0],normal_entry_not_required=True)
        else:require(re.fullmatch('[0-9a-f]{64}',funcs.get(entry,''))is not None,'Normal original caller needs its selected entry')
        answers.append(answer)
    return answers
