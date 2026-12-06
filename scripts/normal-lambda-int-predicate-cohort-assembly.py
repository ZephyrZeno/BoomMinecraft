"""Lower exact static (I)Z Class programs with full Context32 cleanup guards.

The published primitive renderer supplies the Java instruction lowering. The
maintained guarded template supplies entry, post-call and first-error cleanup
checks. Existing primitive and reference machine domains remain unchanged.
"""
from pathlib import Path
import hashlib
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

F=load('int_predicate_assembly_contract','normal-lambda-int-predicate-cohort-source.py')
R=load('int_predicate_assembly_semantics','normal-lambda-int-predicate-cohort-runtime-source.py')
PENDING=load('int_predicate_preserved_Context_cleanup','normal-lambda-ref-z-static-assembly.py')
BASE=PENDING.BASE
require=F.require

_all_method_PCs,PC_SOURCE_INVERSE=F.H.project(PENDING._all_method_PCs,[
    ("ops[-1]['opcode'] == (177 if name == '<init>' else 176)",
     "ops[-1]['opcode'] == (177 if name == '<init>' else 176 if name == '$capture' else 172)")],{})

_body,BODY_SOURCE_INVERSE=F.H.project(BASE.primitive_body,[
    ("plan['rule']==RULE","plan['rule']==F.RULE"),
    ('text=_primitive_template(g,sources)','text=guarded_template(g,sources)')],dict(F=F))

def binding(sources,plan,selection,available_symbols):
    F.verify_contract(sources,plan);member=plan['implementation_member'];uid=member['method']
    expected=dict(class_id=member['class_id'],name=member['name'],descriptor=member['descriptor'],
                  code_sha256=member['code_sha256'],source_sha256=member['class_sha256'])
    functions=selection['selected_function_sha256'];entry='boom_m'+str(uid)
    require(selection['selected_methods'].get(str(uid))==expected,'Exact selected original predicate Code required')
    require(entry in available_symbols and entry+'_body'in available_symbols
            and functions.get(entry)and functions.get(entry+'_body'),'Selected original normal entry and body must be available')
    states={row['class_id']:row for row in selection['selected_classes']};state=states.get(member['class_id'])
    require(state is not None and state['diagnostic']is None and state['source_sha256']==member['class_sha256'],
            'Original static declaring Class initialization eligibility required')
    raw=sources.raw(sources.classes[member['class_id']]);original=raw.methods[sources.classes[member['class_id']]['method_ids'].index(uid)]
    code=raw.code(original)
    require(code is not None and hashlib.sha256(code['bytes']).hexdigest()==member['code_sha256']
            and original['access']&8 and not original['access']&(0x100|0x400),'Independent original concrete static Code required')
    return dict(kind='source-static-normal-entry',label=entry,original_member=member,selected_original_Code=expected,
        entry_SHA256=functions[entry],body_SHA256=functions[entry+'_body'],declaring_Class_state=state,
        owner_initialization_required=True,declared_Java_body_bypass=False)

def body(record,sources,*,selection,available_symbols):
    plan=record['contract'];route=binding(sources,plan,selection,available_symbols)
    F.selected_callers(sources,plan,selection);spans=PENDING.marshal_bounds(plan)
    path=Path(record['class_file']['path']);blob=path.read_bytes()
    require(F.S.artifact(path)==record['class_file'],'Actual generated predicate Class digest required')
    class_proof=R.semantics(blob,plan,record)
    obj=sources.lookup('bootstrap','java/lang/Object')
    require(record['object_constructor']==F.E.source_member(sources,obj,'<init>','()V'),'Exact original Object constructor required')
    ctor=record['object_constructor'];ctor_entry='boom_m'+str(ctor['method'])
    require(ctor_entry in available_symbols and ctor_entry+'_body'in available_symbols,'Original Object constructor normal entry/body required')
    template,template_proof=PENDING._pending_template(record,sources)
    def once(g,inputs):
        require(g is record and inputs is sources,'Only this independently checked predicate record')
        return template
    text,proof=F.clone(_body,guarded_template=once)(record,sources)
    text,PCs=_all_method_PCs(record,text)
    return text,dict(proof,capability=F.RULE,invocation_binding=route,checked_marshal_spans=spans,
        body_Source_inverse=BODY_SOURCE_INVERSE,template_inverse=template_proof,PC_Source_inverse=PC_SOURCE_INVERSE,
        actual_three_method_PC_mapping=PCs,independent_actual_Class=class_proof,
        full_Context_kind_and_pending_checked=True,first_Context32_preserved_through_cleanup=True,
        new_frame_failure_returns_zero=True,exact_I_argument_low32=True,exact_Z_result_lowbit=True,
        active_frame_or_concurrent_GC_admitted=False,actual_runtime_or_machine_admission=False)
