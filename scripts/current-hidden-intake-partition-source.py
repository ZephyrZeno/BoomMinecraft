"""Partition exact current-image observations without dropping unsupported requests.

This is build-time accounting, not Class admission or a claim of backend
coverage. The selected family must still replay full qualification/reservation.
"""
import hashlib

def require(value,message):
    if not value:raise ValueError(message)

def partition(io,context,frontiers,*,accepted_schemas):
    require(frontiers and accepted_schemas,'Nonempty actual observations and explicit source families required')
    templates=context['namespace']['templates'];originals=[]
    for template in templates:
        originals.append((template,io.checked(template['class_file']).read_bytes()))
    entries=[];accepted=[];pending=[];raw_bytes={};accepted_bytes=set();source_qualified=set()
    for index,ref in enumerate(frontiers):
        value=io.read(ref)
        require(value['verified'] and value['actual_build']==context['actual_parent_ref'] and value['actual_PE']==context['current_PE'],
                'Observation must bind the exact actual current image and PE')
        raw=value['requested_Classfile'];blob=io.checked(raw).read_bytes();sha=raw['digest']['sha256']
        require(blob.startswith(b'\xca\xfe\xba\xbe') and len(blob)==raw['digest']['size'] and hashlib.sha256(blob).hexdigest()==sha,
                'Original complete Classfile bytes and hash required')
        duplicate=next((i for i,row in enumerate(entries) if row['Classfile']['digest']['sha256']==sha),None)
        require(sha not in raw_bytes or raw_bytes[sha]==blob,'Equal raw hashes must retain equal complete Class bytes');raw_bytes[sha]=blob
        comparisons=value['complete_template_byte_comparisons'];matches=[]
        require(len(comparisons)==len(originals),'Every installed original template must be compared')
        for comparison,(template,original) in zip(comparisons,originals):
            equal=blob==original
            require(comparison['index']==template['index'] and comparison['Classfile']==template['class_file'] and comparison['byte_equal']==equal,
                    'Whole exact original template comparison must replay')
            if equal:matches.append(template['index'])
        require(value['matching_template_indices']==matches,'Complete template match set required')
        qualification=value['current_source_qualification'];eligible=False;reason=None;proof_ref=None;schema=None
        if qualification['qualified']:
            proof_ref=qualification.get('Source',qualification.get('source'));require(proof_ref is not None,'Qualified observation requires a pinned complete Source proof')
            proof=io.read(proof_ref);schema=proof['schema']
            require(proof['verified'] and proof['parent_build']==context['actual_parent_ref'] and proof['class_file']==raw,
                    'Qualification must bind this actual parent and complete original Classfile')
            if 'shape' in qualification:require(qualification['shape']==proof['entry_shape'],'Whole observed Source dataflow required')
            source_qualified.add(sha)
            if schema not in accepted_schemas:reason='qualified_source_family_not_selected'
            elif matches:reason='already_installed_raw_Classfile_requires_separate_slot_capacity_audit'
            else:eligible=True
        else:reason='unsupported_by_observed_qualifier'
        row=dict(index=index,frontier=ref,Classfile=raw,duplicate_of=duplicate,qualified=qualification['qualified'],qualification=qualification,
            Source=proof_ref,schema=schema,matching_template_indices=matches,selected_family_eligible=eligible,pending_reason=reason)
        entries.append(row)
        if eligible:
            if sha not in accepted_bytes:accepted.append(ref);accepted_bytes.add(sha)
        else:pending.append(row)
    return dict(verified=True,actual_parent=context['actual_parent_ref'],actual_PE=context['current_PE'],observations=entries,accepted_frontiers=accepted,
        observed_requests=len(entries),unique_raw_Classfiles=len(raw_bytes),source_qualified_unique_Classfiles=len(source_qualified),
        qualified_unique_Classfiles=len(accepted_bytes),selected_family_unique_Classfiles=len(accepted_bytes),pending=pending,
        accepted_schemas=sorted(accepted_schemas),all_observed_inputs_accounted_for=True,all_raw_bytes_preserved=True,unsupported_input_not_dropped=True,
        all_captured_variants_supported=not pending,existing_slot_exhaustion_not_recompiled_as_a_new_template=True,
        no_Class_admission_or_native_execution_inferred=True)
