"""Emit explicit stops for unbound, unselected original constructors, never Java."""
from pathlib import Path
import importlib.util,json,re
ROOT=Path(__file__).resolve().parents[1]
_spec=importlib.util.spec_from_file_location('constructor_pending_original_pins',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(A)
HELPER=ROOT/'native/diagnostic/unselected_constructor.asm.inc'

def project(inventory_ref):
    inventory=json.loads(A.checked(inventory_ref).read_bytes())
    A.require(inventory['verified']and inventory['only_original_unselected_constructor_methods']and
        inventory['all_current_objects_rehashed']and not inventory['selected_Java_or_existing_owners_redefined'],
        'Actual COFF owner inventory required')
    selection_ref=inventory['original_Source_selection'];selection=json.loads(A.checked(selection_ref).read_bytes())
    model_ref=inventory['original_constructor_model'];A.require(selection['constructor_invocation_sites']['metadata']==model_ref,'Original constructor metadata identity differs')
    model=json.loads(A.checked(model_ref).read_bytes());records={row['method']:row for row in model['records']}
    A.require(len(records)==len(model['records']),'Unique original constructor metadata required')
    classes={row['class_id']for row in selection['selected_classes']};names=inventory['unbound_imports']
    A.require(names and names==sorted(set(names))and all(re.fullmatch(r'boom_m\d+',name)for name in names),'Exact unique unbound method names required')
    facts=[];parts=['option casemap:none\n',HELPER.read_text(encoding='utf8'),'\n']
    for name in names:
        uid=int(name[6:]);row=records.get(uid)
        A.require(row is not None and row['available']and row['owner']in classes and str(uid)not in selection['selected_methods']
            and name not in selection['selected_function_sha256']and row['code_sha256']and row['source_sha256'],
            'Only original unselected constructor Code may receive a stop')
        facts.append(dict(symbol=name,UID=uid,Class=row['owner'],slot=row['slot'],descriptor=row['descriptor'],
            original_Class_SHA256=row['source_sha256'],original_Code_SHA256=row['code_sha256'],Java_implementation_supplied=False))
        parts.append(f'PUBLIC {name}\n{name} PROC\n mov edx,{uid}\n jmp boom_unselected_original_constructor_stop\n{name} ENDP\n')
    parts.append('END\n');inputs=[inventory_ref,selection_ref,model_ref,A.artifact(__file__),A.artifact(HELPER),A.artifact(A.__file__)]
    for ref in inputs:A.checked(ref)
    return ''.join(parts),dict(verified=True,rows=facts,original_owner_inventory=inventory_ref,inputs=inputs,inputs_before_after_equal=True,
        diagnostic_only=True,provided_Java_methods=0,Context_kind=20,Context_PC=0,Context_UID_from_original_declaration=True,
        pending_Throwable_and_earlier_error_preserved=True,Native_executed=False,full_game_ready=False)
