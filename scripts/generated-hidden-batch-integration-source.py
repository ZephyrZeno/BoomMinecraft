"""Declaration-derived full-image dimensions for a multi-template hidden batch."""
def require(value,message):
    if not value:raise ValueError(message)


def plan(previous,namespace,root_scope,*,name_capacity,STE_rows,actual_objects):
    slots=namespace['slots'];start=len(previous['templates']);groups=namespace['batch_groups']
    require(namespace.get('batch_only') and slots and groups,'Explicit nonempty batch required')
    require(namespace['all_slots']==previous['all_slots']+slots and namespace['templates'][:start]==previous['templates'] and
            len(namespace['templates'])==start+len(groups),'Complete retained hidden prefix and template tail required')
    require(namespace['all_normal_additions']==previous['all_normal_additions'] and namespace['all_named_additions']==previous['all_named_additions'] and
            not namespace['named_additions'],'All ordinary/named identities must remain exact')
    methods=[m for slot in slots for m in slot['methods']];fields=[slot['static_field']for slot in slots]
    for key,rows in [('type_capacity',slots),('method_capacity',methods),('field_capacity',fields)]:
        old=previous[key];require(namespace['old_'+key]==old and namespace[key]==old+len(rows)<2**32,'Complete declaration-derived capacity required: '+key)
        require([r['type_id']if key=='type_capacity'else r['id']for r in rows]==list(range(old,old+len(rows))),'Exact contiguous identity tail required')
    require(namespace['runtime_rows']==previous['runtime_rows']+len(slots),'One RTYP row per new Class required')
    counts={index:0 for index in range(start,len(namespace['templates']))}
    for slot in slots:
        require(slot['template_index']in counts and slot['class_file']==namespace['templates'][slot['template_index']]['class_file'],
                'Every Class must retain its own original template')
        counts[slot['template_index']]+=1
        require(len(slot['methods'])==2 and slot['methods'][1]['name']=='<clinit>' and slot['methods'][1]['descriptor']=='()V' and
                all(m['access']==8 and m['class_id']==slot['type_id']for m in slot['methods']), 'Complete original static entry and initializer required')
        require(slot['static_field']['name']=='_D_0' and slot['static_field']['descriptor']=='Ljava/lang/invoke/LambdaForm;' and slot['static_field']['access']==24,
                'Exact hidden ClassData field declaration required')
    spans=namespace['new_failure_root_spans'];require(len(spans)==len(groups) and all(counts.values()),'One occupied root span per template required')
    require(spans==[dict(symbol='boom_hidden_definition_roots_template'+str(i),count=2*counts[i])for i in counts],
            'Every physical ClassData/failure cell must be registered exactly once')
    for key in ['total_spans','selected_spans','selected_cells','ordinary_static_cells','Class_module_loader_cells']:
        require(type(root_scope[key])is int and 0<root_scope[key]<2**32,'Actual positive parent root scope required')
    require(all(type(n)is int and n>0 for n in [name_capacity,STE_rows,actual_objects]),'Actual loading/frame/object dimensions required')
    expected=dict(root_scope);cells=2*len(slots)
    expected.update(total_spans=root_scope['total_spans']+len(spans),selected_spans=root_scope['selected_spans']+len(spans),
                    selected_cells=root_scope['selected_cells']+cells,Class_module_loader_cells=root_scope['Class_module_loader_cells']+len(slots),
                    new_ClassData_failure_cells=cells)
    return dict(verified=True,hidden_classes=len(slots),hidden_methods=len(methods),hidden_fields=len(fields),hidden_clinits=len(slots),
                static_entry_rows=len(methods)-len(slots),template_indices=list(counts),new_templates=len(groups),
                hidden_templates=len(namespace['templates']),hidden_slots=len(namespace['all_slots']),retained_named_classes=len(previous['all_named_additions']),
                type_capacity=namespace['type_capacity'],method_capacity=namespace['method_capacity'],field_capacity=namespace['field_capacity'],
                runtime_rows=namespace['runtime_rows'],old_STE_rows=STE_rows,STE_rows=STE_rows+len(methods),name_capacity=name_capacity,
                previous_root_scope=root_scope,root_scope=expected,new_root_cells=cells,actual_objects=actual_objects,
                all_counts_from_complete_declarations=True,actual_Class_states_not_inferred=True)
