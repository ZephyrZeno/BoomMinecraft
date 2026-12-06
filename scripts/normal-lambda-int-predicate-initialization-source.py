"""Enumerate source-bound parent, default-interface and static-target states.

Initialization dependencies are distinct from selected method bodies. This
pure API does not synthesize states, skip initialization, or allocate IDs.
"""
from pathlib import Path
import copy
import hashlib
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('predicate_initialization_contract',ROOT/'scripts/normal-lambda-int-predicate-cohort-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
require=F.require

def dependencies(sources,records,selection):
    require(records and len({g['type_id']for g in records})==len(records),'Unique complete candidate records required')
    states={row['class_id']:row for row in selection['selected_classes']}
    require(len(states)==len(selection['selected_classes']),'Unique selected original Class states required')
    classes={};uses=[]
    def fact(cid):
        if cid in classes:return classes[cid]
        cls=sources.classes[cid];raw=sources.raw(cls)
        defaults=[];initializer=None
        for mid,method in zip(cls['method_ids'],raw.methods):
            code=raw.code(method)
            if method['name']=='<clinit>':initializer=mid
            if cls['access']&0x200 and method['name']not in('<init>','<clinit>')and not method['access']&(8|2|0x400):
                require(code is not None,'Original default interface method must have Code')
                defaults.append(dict(UID=mid,name=method['name'],descriptor=method['descriptor'],access=method['access'],Code_SHA256=hashlib.sha256(code['bytes']).hexdigest()))
        state=states.get(cid)
        if state is not None:
            require(state['source_sha256']==cls['origin']['sha256']and state['diagnostic']is None,'Existing initialization state must retain original source and eligibility')
            if initializer is not None:
                require(selection['selected_function_sha256'].get('boom_batch_initialize_'+str(cid)),'Original Class with clinit must retain its initializer function')
        result=dict(class_id=cid,name=cls['name'],loader=cls['origin']['loader'],Class_SHA256=cls['origin']['sha256'],interface=bool(cls['access']&0x200),default_methods=defaults,clinit_UID=initializer,selected_state=copy.deepcopy(state),requires_original_selection=state is None)
        classes[cid]=result;return result
    def interface_graph(cid,seen):
        if cid in seen:return
        cls=sources.classes[cid];require(cls['access']&0x200,'Original SAM ancestry must contain interfaces')
        seen.add(cid)
        for name in cls['interfaces']:
            parent=sources.lookup(cls['origin']['loader'],name)
            require(parent is not None,'Original defining-loader interface parent required')
            interface_graph(parent['id'],seen)
    for g in records:
        plan=g['contract'];F.verify_contract(sources,plan)
        obj=sources.lookup('bootstrap','java/lang/Object');require(obj is not None,'Original Object parent required')
        interfaces=set();interface_graph(plan['interface']['class_id'],interfaces)
        require(g['type']['parent_component']==obj['id']and set(g['type']['ancestors'])==interfaces|{obj['id']},'Exact original interface hierarchy and Object parent required')
        required=[(obj['id'],'generated-Class-superclass')]
        required +=[(cid,'declares-original-default-method')for cid in g['type']['ancestors']if cid in interfaces and fact(cid)['default_methods']]
        required.append((plan['implementation_member']['class_id'],'original-static-implementation-owner'))
        for cid,reason in required:
            row=fact(cid);uses.append(dict(type_id=g['type_id'],class_id=cid,symbol='boom_class'+str(cid),reason=reason,original_Class_SHA256=row['Class_SHA256']))
    required_ids={row['class_id']for row in uses}
    required_classes=[classes[cid]for cid in sorted(required_ids)]
    return dict(verified=True,records=len(records),uses=uses,classes=required_classes,
        missing_original_states=[row for row in required_classes if row['requires_original_selection']],
        missing_symbols=['boom_class'+str(row['class_id'])for row in required_classes if row['requires_original_selection']],
        original_initialization_not_bypassed=True,physical_owner_admission_pending=True,full_game_ready=False)

def verify(sources,records,selection,proof):
    require(proof==dependencies(sources,records,selection),'Complete original initialization dependency replay differs')
    return True
