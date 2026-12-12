"""Generate raw invokeBasic requests directly from admitted LambdaForm class files.

A constant-pool index is local to its class. An assigned caller owns one packet
per index, including every bytecode occurrence. Family-specific validation of
the original dataflow and emitted assembly remains mandatory.
"""
from pathlib import Path
import hashlib
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('flow_plan_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


IR = load('verify-translation-ir')
LINK = load('lookup-flow-linked-source')
require = LINK.require
PRIMITIVES = dict(Boolean='Z', Byte='B', Char='C', Short='S', Int='I', Long='J', Float='F', Double='D', Void='V')


def type_id(kind, ids, *, result=False):
    if kind == {'Object': 'java/lang/Object'}:
        key = 'Object'
    else:
        require(isinstance(kind, str) and kind in PRIMITIVES and (kind != 'Void' or result),
                'Expected a basic method handle type')
        key = PRIMITIVES[kind]
    require(key in ids and type(ids[key]) is int and ids[key] > 0, 'Missing canonical type identity')
    return ids[key]


def declarations(raw, proof, ids):
    """Read original call instructions independently of the compiled carrier."""
    require(raw.name == proof['raw_class_name'] == 'java/lang/invoke/LambdaForm$MH'
            and proof['verified'] and proof['flow_family'] in LINK.APIS
            and len(raw.methods) == 2 and raw.methods[1]['name'] == '<clinit>',
            'Qualified MH entry and initializer required')
    calls = {}
    for ordinal, (method, digest) in enumerate(zip(raw.methods, ('entry_Code_SHA256', 'initializer_Code_SHA256'))):
        body = raw.code(method)
        require(body is not None and hashlib.sha256(body['bytes']).hexdigest() == proof[digest],
                'The method body differs from the admitted class')
        for op in IR.stream(body['bytes']):
            opcode = op['opcode']
            if opcode not in (182, 183, 184, 185):
                continue
            cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
            member = raw.member(cp)
            if member['name'] != 'invokeBasic':
                continue
            require(ordinal == 0 and opcode == 182 and not member['interface']
                    and member['owner'] == 'java/lang/invoke/MethodHandle',
                    'Only original MethodHandle.invokeBasic virtual calls are eligible')
            if cp not in calls:
                signature = IR.descriptor(member['descriptor'])
                calls[cp] = dict(CP=cp, full_user_argument_ids=[type_id(k, ids) for k in signature['parameters']],
                                 result=type_id(signature['result'], ids, result=True), mode=2,
                                 request_ABI='MHSI64/1', complete_BSGN=False, original_call_PCs=[])
            calls[cp]['original_call_PCs'].append(dict(method_ordinal=ordinal, PC=op['pc'], opcode=opcode))
    require(calls, 'Original invokeBasic sites required')
    return list(calls.values())


def requests_for_slots(declared, slots):
    callers = [slot['type_id'] for slot in slots]
    require(callers and len(set(callers)) == len(callers) and all(type(k) is int and k > 0 for k in callers),
            'Expected distinct assigned caller types')
    return [dict(site, caller=caller) for caller in callers for site in declared]


def counts(requests):
    require(requests and len({(r['caller'], r['CP']) for r in requests}) == len(requests),
            'A caller can have only one request per constant')
    occurrences = [(r['caller'], pc['method_ordinal'], pc['PC']) for r in requests for pc in r['original_call_PCs']]
    require(all(r['original_call_PCs'] for r in requests) and len(set(occurrences)) == len(occurrences),
            'A bytecode call must bind to exactly one packet')
    return dict(callers=len({r['caller'] for r in requests}), packets=len(requests),
                occurrences=len(occurrences), argument_entries=sum(len(r['full_user_argument_ids']) for r in requests))


def build(io, view, code, table, sorts):
    """Use the declaration plan as the input to link review for the whole batch."""
    groups, rows, inverses, inputs = [], [], [], []
    require(view['batch_groups'] and len(view['batch_groups']) == len(code['groups'])
            and len(sorts) == table['type_capacity'] == view['type_capacity'],
            'The complete batch and its final type table are required')
    for ordinal, (group, row) in enumerate(zip(view['batch_groups'], code['groups'], strict=True)):
        family = group['family']
        require(group['ordinal'] == ordinal and row['family'] == family and family in LINK.APIS
                and all(group[k] == v for k, v in row['group'].items()), 'Mismatched compiled group')
        local, proof = io.read(group['namespace']), io.read(group['definition_source'])
        support, carrier = io.read(row['support']), io.read(row['carrier'])
        require(proof['flow_family'] == family and proof['target_build'] == view['parent']
                and proof['class_file'] == group['Classfile'] == carrier['raw_Classfile'] == local['class_file']
                and support['compiler_slots'] == row['carrier'] and local['definition_source'] == group['definition_source']
                and support['source'] == group['definition_source']
                and carrier['namespace'] == support['namespace'] == group['namespace'],
                'A compiled group must have the original class and its own namespace')
        raw = IR.Source(io.checked(group['Classfile']).read_bytes())
        declared = declarations(raw, proof, table['canonical_type_ids'])
        planned = requests_for_slots(declared, local['slots'])
        checked, inverse = LINK.review_group(io, family, local, carrier, support, table, sorts)
        expected = {(r['caller'], r['CP']): r for r in planned}
        require(len(checked) == len(planned) == len(expected)
                and all(expected.pop((r['caller'], r['CP']), None) == r for r in checked) and not expected,
                'Compiled call packets and bytecode occurrences must agree with the original declarations')
        rows.extend(checked)
        groups.append(dict(group=group, support=row['support'], carrier=row['carrier'],
                           requests=checked, source_family=family))
        path = Path(__file__).with_name('derived-lambdaform-'+LINK.APIS[family]+'-integration-source.py')
        api = io.load('review_lookup_flow_'+family, path)
        inverses.append(dict(ordinal=ordinal, Source=io.artifact(path), type_domain_projection=inverse,
                             all_declaration_and_raw_MHSI_checks_retained=True))
        inputs += [group['namespace'], group['Classfile'], group['definition_source'], row['support'], row['carrier'],
                   support['assembly'], io.artifact(path), io.artifact(api.BASE.__file__), *getattr(api, 'SOURCE_INPUTS', [])]
    require([slot['type_id'] for slot in view['slots']] == list(dict.fromkeys(r['caller'] for r in rows)),
            'Every assigned caller must appear in template order')
    inputs += [io.artifact(p) for p in (__file__, IR.__file__, LINK.__file__, LINK.L.__file__)]
    return dict(groups=groups, requests=rows, type_domain_guard_projection=inverses,
                dimensions=counts(rows), inputs=inputs)
