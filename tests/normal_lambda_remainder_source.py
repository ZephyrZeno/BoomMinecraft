"""Pure Source orchestration tests with locked real inputs, no machine runtime."""
import copy
import json
from pathlib import Path


def run(D,sources,selection,catalogue,remaining,exclusions,result,definitions):
    rows=[]
    def test(name,body):body();rows.append(dict(name=name,verified=True))
    def need(value):D.require(value,'Remainder Source assertion')
    def reject(fn):
        try:fn()
        except(ValueError,AssertionError):return
        raise AssertionError('Expected finite Source rejection')
    plans=result['rows'];bindings=[p['binding']for p in plans]
    test('finite_original_scope_and_unique_factory_bindings',lambda:need(len(bindings)==len(set(bindings))and
        all(any(p['original_host_name'].startswith(prefix)for prefix in result['scope_original_name_prefixes'])for p in plans)))
    test('all_discovered_rows_unobserved_and_no_new_namespace',lambda:need(
        all(p['observed_execution']is False for p in plans)and result['no_namespace_or_HCD_templates_reserved']))
    # The existing already-closed CP43 record is a positive Source fixture only.
    # It stays excluded from all newly proposed contracts and no IDs are minted.
    fixture,= [p for p in plans if p['binding']=='boom_batch_call_52048_43_186']
    test('already_Source_closed_CP43_excluded_not_runtime_observed',lambda:need(
        fixture['status']=='excluded_fulfilled_Source'and not fixture['fulfillment']['constructor_factory_SAM_execution_claimed']))
    old=json.loads(Path(fixture['fulfillment']['record']['path']).read_bytes());contract=old['contract']
    test('known_real_shared_CP_contract_replays_existing_formal_API',lambda:need(
        len(D.X.verify_contract(sources,contract))==2))
    bad=copy.deepcopy(contract);bad['source_instructions'][1]['code_sha256']='0'*64
    test('changed_secondary_original_Code_rejected',lambda:reject(lambda:D.X.verify_contract(sources,bad)))
    bad=copy.deepcopy(contract);bad['source_instructions'].pop()
    test('missing_shared_occurrence_rejected',lambda:reject(lambda:D.X.verify_contract(sources,bad)))
    bad=copy.deepcopy(contract);bad['source_instructions'].append(copy.deepcopy(bad['source_instructions'][0]))
    test('duplicate_shared_occurrence_rejected',lambda:reject(lambda:D.X.verify_contract(sources,bad)))
    original=next(r for r in catalogue['rows']if r.get('symbol')==fixture['binding'])
    badrow=copy.deepcopy(original);badrow['source_sha256']='0'*64
    test('wrong_original_Class_SHA_cannot_hide_behind_fulfillment',lambda:reject(lambda:D.discover(
        sources,selection,dict(rows=[badrow]),remaining,prefixes=result['scope_original_name_prefixes'],fulfilled_bindings=exclusions)))
    badselection=dict(selection,source_batch_summary_sha256='0'*64)
    test('foreign_source_epoch_rejected',lambda:reject(lambda:D.discover(sources,badselection,catalogue,remaining,
        prefixes=result['scope_original_name_prefixes'],fulfilled_bindings=exclusions)))
    test('empty_implicit_broad_scope_rejected',lambda:reject(lambda:D.discover(sources,selection,catalogue,remaining,
        prefixes=[],fulfilled_bindings=exclusions)))
    ready=[p for p in plans if p['status']=='Source_contract_and_Class_ready']
    def actual_classes():
        for plan in ready:
            c=json.loads(Path(plan['contract']['path']).read_bytes());blob=Path(plan['derived_class']['path']).read_bytes()
            D.X.verify_contract(sources,c);D.V.semantics(blob,c)
            need(not plan['global_type_method_field_IDs_reserved']and not plan['automatic_namespace_append_admitted'])
    test('every_derived_Class_reparsed_independently_without_ID_allocation',actual_classes)
    def frontend_scope():
        for plan in ready:
            if not plan['actual_selected_frontdoor_available']:need(bool(plan['runtime_dependency_defer_reason']))
            else:
                proof=json.loads(Path(plan['current_frontdoor']['path']).read_bytes())
                need(proof['verified']and proof['source_only'])
                if proof['kind']=='selected_original_virtual_interface_thunk':
                    need(not proof['abstract_declaration_called_directly']and not proof['all_possible_receiver_targets_runtime_complete'])
    test('actual_frontdoor_or_exact_defer_no_abstract_body_substitution',frontend_scope)
    return dict(verified=True,source_only=True,case_count=len(rows),cases=rows,
        actual_new_derived_Classes_checked=len(ready),known_CP43_used_only_as_excluded_positive_Source_fixture=True,
        metadata_global_ID_uniqueness_or_runtime_closure_proved=False,ML_LINK_Native_Guest_Git=False)
