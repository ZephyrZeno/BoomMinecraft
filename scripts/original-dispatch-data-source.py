"""Select complete original virtual tables and receiver constraints for AOT builds."""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


A=load('original_dispatch_delta','original-source-delta.py')
B=load('original_dispatch_cache','batch-source.py')
D=load('original_dispatch_tables','select-batch-dispatch.py')
C=load('original_dispatch_Class','normal-lambda-source.py')
require=A.require


def project(sources,current,delta):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Checked original Source delta required')
    additions=delta['source_map_additions'];wanted=additions['selected_dispatch_data_sha256']
    require(wanted and additions['selected_dispatch_sites']and additions['selected_dispatch_tables'],
            'Nonempty original sites, complete tables and data required')
    cache=B.Sources();contract=sources.summary['dispatch'];A.checked(contract['index']);reader=D.Dispatch(contract,cache)
    inputs=[contract['index']];facts=[];parts=[];exports=[];used_sites=set();used_tables=set();targets=set()
    for symbol,sha in sorted(wanted.items()):
        if symbol.startswith('boom_batch_vtable'):
            ident=symbol.removeprefix('boom_batch_vtable');row=current['selected_dispatch_tables'][ident]
            require(row==additions['selected_dispatch_tables'][ident]==reader.table(int(ident)),
                    'Complete original receiver table differs; pruning is forbidden')
            for item in row['rows']:
                if item['target'] is not None:
                    targets.add(item['target'])
            if row['array_target'] is not None:
                targets.add(row['array_target'])
            text=D.table_source(row);used_tables.add(ident)
        else:
            require(symbol.startswith('boom_batch_vconstraints_'),'Only original table/constraint data admitted')
            label=symbol.removeprefix('boom_batch_vconstraints_');row=current['selected_dispatch_sites'][label]
            require(row==additions['selected_dispatch_sites'][label]==reader.site(label),'Exact original virtual site required')
            host=sources.classes[row['caller_class']];raw=sources.raw(host);member=raw.member(row['constant'])
            require(row['class_sha256']==host['origin']['sha256']and row['diagnostic'] is None and
                    row['descriptor']==member['descriptor']and row['opcode']in(182,185), 'Original Class/CP/descriptor required')
            symbolic=sources.lookup(host['origin']['loader'],member['owner'])
            require(symbolic is not None and symbolic['id']==row['dispatch']['symbolic_owner'],'Original symbolic defining loader/owner required')
            callers=[];selected=[]
            for uid,method in zip(host['method_ids'],raw.methods):
                code=raw.code(method)
                if code is None:continue
                pcs=[]
                for op in C.I.stream(code['bytes']):
                    if op['opcode']!=row['opcode']:continue
                    cp=op['operand']['Constant']if op['opcode']==182 else op['operand']['Interface']['constant']
                    if cp==row['constant']:pcs.append(op['pc'])
                if not pcs:continue
                digest=hashlib.sha256(code['bytes']).hexdigest();callers.append(uid)
                if str(uid)in current['selected_methods']:
                    require(current['selected_methods'][str(uid)]==dict(class_id=host['id'],name=method['name'],descriptor=method['descriptor'],
                        code_sha256=digest,source_sha256=host['origin']['sha256']),'Selected original caller identity/Code differs');selected.append(uid)
                facts.append(dict(label=label,UID=uid,PCs=pcs,Code_SHA256=digest))
            require(callers==row['caller_methods']and selected,'Exact original virtual caller coverage required')
            require(str(row['table'])in current['selected_dispatch_tables'],'Referenced complete original table required')
            text=D.constraint_source(row);used_sites.add(label)
        ref=contract['units'][row['assembly_unit']]['assembly'];path=A.checked(ref);inputs.append(ref)
        require(cache.fragment(path,symbol,text)==text and hashlib.sha256(text.encode()).hexdigest()==sha,
                'Complete cached original dispatch data differs')
        if not text.startswith('.const\n'):raise ValueError('Read-only original dispatch fragment required')
        if 'PUBLIC '+symbol+'\n'not in text:text=text.replace(symbol+' ', 'PUBLIC '+symbol+'\n'+symbol+' ',1)
        parts.append(text);exports.append(symbol)
    require(used_sites==set(additions['selected_dispatch_sites'])and used_tables==set(additions['selected_dispatch_tables']),
            'Every new site and complete table must have corresponding data')
    body='\n'.join(parts);definitions=set(re.findall(r'^(boom_\w+) (?:LABEL|QWORD|DWORD|WORD|BYTE)\b',body,re.M))
    references=set(re.findall(r'\bboom_\w+\b',body));imports=sorted(references-definitions)
    require(set(exports)<=definitions and not re.search(r'^\.(?:code|data\??)\b',body,re.M),'Only complete read-only original data admitted')
    assembly='option casemap:none\n'+''.join('EXTERN '+name+':BYTE\n'for name in imports)+body+'\nEND\n'
    return dict(assembly=assembly,exports=exports,imports=imports,original_callers=facts,sites=sorted(used_sites),tables=sorted(used_tables),inputs=inputs,
        target_Code_selection=[dict(UID=uid,original_Code_selected=str(uid)in current['selected_methods'])for uid in sorted(targets)],
        unselected_target_UIDs=[uid for uid in sorted(targets)if str(uid)not in current['selected_methods']],
        target_machine_qualification_required=True,complete_cached_data_replay=True,receiver_pruning=False,writable_data=False,Code_emitted=False,
        Native_executed=False,full_game_ready=False)
