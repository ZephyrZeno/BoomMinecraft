"""Append a complete mixed Lambda cohort to five physical Class query tables.

Original CP/Code/loader/module contracts and generated Class bytes are replayed
through the mixed validator. A private batch projection retains the named query
producer's attribute and ordered-interface rules. No files or runtime are written.
"""
from pathlib import Path
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location(
        'mixed_queries_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value


M = load('normal-lambda-mixed-after-named-runtime-source')
Q = load('named-generated-class-queries-source')
R, need = Q.R, M.require
ROLES = ('enclosing-method-service', 'declaring-class-service', 'class-raw-annotations-service',
         'class-permitted-subclasses-service', 'class-interfaces-service')

# These are exact, reversible seams in the maintained single-Class producer.
# Its original attribute checks, complete directory checks and ordered old IDs
# remain in the compiled private function.
BATCH_EDITS = [
    ("g,=namespace['named_additions'];I=R.module('verify-translation-ir');raw=I.Source(R.checked(g['class_file']).read_bytes())",
     "records=namespace['new_normal_additions'];raws=QUALIFIED_RAWS"),
    ("raw.name==g['raw_class_name']and not any(name in{'InnerClasses','EnclosingMethod','NestHost','NestMembers','RuntimeVisibleAnnotations','PermittedSubclasses'}for name,_ in raw.attrs)",
     "all(raw.name==g['contract']['generated_name']and not any(name in{'InnerClasses','EnclosingMethod','NestHost','NestMembers','RuntimeVisibleAnnotations','PermittedSubclasses'}for name,_ in raw.attrs)for g,raw in zip(records,raws))"),
    ("need(new==old+1 and g['type_id']==old,'One complete ordinary type append required')",
     "need(records and len(records)==len(raws)and new==old+len(records)and [g['type_id']for g in records]==list(range(old,new)),'One complete contiguous mixed type batch required')"),
    ("e.replace(anchor,empty+anchor,'Raw ordinary Class has no lexical attribute')\n        plans.append(e.plan(type_capacity=new,absent_attributes_source=g['class_file']))",
     "e.replace(anchor,empty*len(records)+anchor,'Raw ordinary Class has no lexical attribute')\n        plans.append(e.plan(type_capacity=new,absent_attributes_source=[g['class_file']for g in records]))"),
    ("e.replace(endlabel,' DWORD 1,0\\n QWORD 0\\n'+endlabel,'Source-proven absent ordinary Class attribute')\n        plans.append(e.plan(type_capacity=new,absent_attributes_source=g['class_file']))",
     "e.replace(endlabel,' DWORD 1,0\\n QWORD 0\\n'*len(records)+endlabel,'Source-proven absent ordinary Class attribute')\n        plans.append(e.plan(type_capacity=new,absent_attributes_source=[g['class_file']for g in records]))"),
    ("""    direct=[]
    for name in raw.interfaces:
        desc='L'+name+';';need(desc in type_ids,'Exact original direct interface type required');direct.append(type_ids[desc])
    need(len(direct)==len(set(direct))and all(t in g['type']['ancestors']for t in direct),'Unique source direct interfaces must belong to the ancestry')""",
     """    direct=[];declared_rows=[]
    for g,raw in zip(records,raws):
        declared=[]
        for name in raw.interfaces:
            desc='L'+name+';';need(desc in type_ids,'Exact original direct interface type required');declared.append(type_ids[desc])
        need(len(declared)==len(set(declared))and all(t in g['type']['ancestors']for t in declared),'Unique source direct interfaces must belong to the ancestry')
        declared_rows.append(dict(type_id=g['type_id'],interfaces=declared,offset=count+len(direct)))
        direct.extend(declared)"""),
    ("e.replace(ids_label,f' DWORD 1,{len(direct)}\\n QWORD {count}\\n'+ids_label,'Ordinary declared direct-interface row')",
     "e.replace(ids_label,''.join(f\" DWORD 1,{len(row['interfaces'])}\\n QWORD {row['offset']}\\n\"for row in declared_rows)+ids_label,'Ordinary declared direct-interface row')"),
    ("Class_source=g['class_file'],direct_interfaces=direct,",
     "Class_sources=[g['class_file']for g in records],direct_interfaces=direct,direct_interface_rows=declared_rows,"),
]


def qualify(namespace, normal_proof, authority, *, sources, prefix, prior):
    """Read every real Class and replay its complete original rule and lineage."""
    M._source_domain(sources, prefix, prior)
    M.validate_lineage(prefix, prior, namespace)
    need(authority == sources.summary['class_literals']['index'], 'Exact original mirror authority required')
    records = namespace['new_normal_additions']
    need(isinstance(records, list) and records, 'Complete nonempty mixed query cohort required')
    need(set(normal_proof['per_record']) == {str(g['type_id']) for g in records},
         'Exactly the complete mixed cohort needs independent normal proofs')
    validate = M.validator(authority, sources=sources)
    cid, uid, fid = (prior[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    raws, bindings, facts = [], {}, []
    for g in records:
        blob = R.checked(g['class_file']).read_bytes()
        validate(g, blob, cid, uid, fid)
        raw = M.C.I.Source(blob)
        plan = g['contract']; fact = normal_proof['per_record'][str(cid)]
        need(raw.name == plan['generated_name'] and g['class_mirror']['flags'] & 2,
             'Actual hidden normal Lambda Class required')
        need(fact['host_type_id'] == plan['host']['class_id']
             and fact['interface_type_id'] == plan['interface']['class_id'],
             'Same original Lambda host and direct interface proof required')
        need(raw.interfaces == [plan['interface']['name']], 'Exact original SAM direct declaration required')
        desc = 'L' + plan['interface']['name'] + ';'; ident = fact['interface_type_id']
        need(desc not in bindings or bindings[desc] == ident, 'One loader-qualified identity per direct interface')
        bindings[desc] = ident; raws.append(raw)
        facts.append(dict(type_id=cid, host_type_id=fact['host_type_id'], interface_type_id=ident,
                          Class_source=g['class_file'], rule=plan['rule']))
        cid += 1; uid += 3; fid += len(g['layout']['fields'])
    need((cid, uid, fid) == tuple(namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity')),
         'Exact complete mixed Class/method/field tail required')
    return raws, bindings, facts


def restore(text, inverse):
    """Restore a projected table from its complete ordered literal inverse."""
    need(R.sha(text) == inverse['projected_SHA256'], 'Complete projected query Source identity required')
    prefix = inverse['added_extern_prefix']
    need(text.startswith(prefix), 'Exact imported Source prefix required')
    text = text[len(prefix):]
    for edit in reversed(inverse['edits']):
        need(text.count(edit['after']) == 1, 'Unique complete query Source inverse required')
        text = text.replace(edit['after'], edit['before'], 1)
    need(R.sha(text) == inverse['original_SHA256'], 'Complete original query Source identity required')
    return text


def project_units(namespace, normal_proof, authority, current_units, *, sources, prefix, prior):
    """Return all five text plans; callers may deduplicate qualified consumers."""
    raws, bindings, facts = qualify(namespace, normal_proof, authority, sources=sources, prefix=prefix, prior=prior)
    units = current_units if isinstance(current_units, dict) else {u['role']: u for u in current_units}
    need(all(role in units and units[role]['role'] == role for role in ROLES), 'Every exact physical query owner required')

    class Edit(R.Edit):
        def plan(self, **detail):
            result = super().plan(**detail)
            marker = '\n.code\n'
            need(self.original.count(marker) == self.text.count(marker) == 1, 'One complete original executable suffix required')
            need(self.text.endswith(self.original[self.original.index(marker):]), 'All original complete executable Source must remain exact')
            inverse = dict(original_SHA256=R.sha(self.original), projected_SHA256=R.sha(self.text), added_extern_prefix=self.extern_prefix,
                           edits=[dict(before=a, after=b, label=label) for a, b, label in self.edits])
            need(restore(self.text, inverse) == self.original, 'Whole original query Source inverse required')
            return dict(result, Source_inverse=inverse, all_original_executable_Source_byte_equal=True,
                        Source_only=True, actual_runtime_or_machine_admission=False)

    helpers = M.private_module(R, MODULES=dict(R.MODULES), Edit=Edit)
    writer, inverse = M.STATIC.F.H.project(Q.project_units, BATCH_EDITS,
                                         dict(R=helpers, QUALIFIED_RAWS=raws))
    plans, model = writer(namespace, bindings, units)
    need(tuple(p['role'] for p in plans) == ROLES, 'All five physical Class query projections required')
    for plan in plans:
        owner = units[plan['role']]
        need(plan['original_assembly'] == owner['assembly'] and plan['replaced_object'] == owner['object'],
             'Every query replacement must retain its actual current owner')
    model.update(normal_Lambda_Class=True, mixed_rule_counts=M.rule_counts(namespace['new_normal_additions']),
                 normal_record_source_verified=True, original_contracts_replayed=True, qualified_records=facts,
                 query_producer_Source_inverse=inverse, private_producer_instance=True,
                 published_module_globals_modified=False, all_original_executable_Source_byte_equal=True,
                 class_nest_identity_from_new_MHRM_self_row=False,
                 original_hidden_nestmate_hosts=sorted({r['host_type_id'] for r in facts}),
                 hidden_nestmate_member_domain_separately_required=True,
                 whole_retained_named_normal_and_hidden_lineage_verified=True, Source_only=True,
                 actual_runtime_or_machine_admission=False)
    return plans, model
