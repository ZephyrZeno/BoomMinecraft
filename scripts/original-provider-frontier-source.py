"""Derive the next immutable original-Code roots from complete frontiers.

Already selected Java entries must have both source-owned entry and body
digests. Native declarations and invokedynamic contracts remain separate;
an exported symbol alone never certifies a Lambda contract or runtime closure.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def load(name):
    spec=importlib.util.spec_from_file_location('provider_frontier_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


I=load('verify-translation-ir')


def need(value,message):
    if not value:raise ValueError(message)


def discover(frontiers,selection,classes,read_class,*,current_symbols):
    """Pure caller-bound projection over one locked catalogue and source plan."""
    need(isinstance(frontiers,list)and frontiers and [r['id']for r in classes]==list(range(len(classes))),
         'Complete nonempty frontier inputs and dense original class catalogue required')
    need(isinstance(current_symbols,(set,frozenset))and all(isinstance(s,str)for s in current_symbols),
         'Caller-qualified current genuine symbol set required')
    owners={}
    for row in classes:
        for slot,uid in enumerate(row['method_ids']):
            need(type(uid)is int and uid not in owners,'Unique original method ownership required')
            owners[uid]=row,slot
    selected=selection['selected_methods'];functions=selection['selected_function_sha256']
    requests=set();contracts={};facts={}
    for frontier in frontiers:
        lazy=frontier['lazy_targets'];rows=frontier['rows']
        need(isinstance(lazy,list)and len(lazy)==len(set(lazy))and isinstance(rows,list),
             'Complete unique lazy frontier list required')
        for symbol in lazy:
            match=re.fullmatch(r'boom_m(\d+)',symbol)
            need(match is not None,'Lazy frontier must retain its exact original method entry')
            requests.add(int(match[1]))
        for row in rows:
            symbol=row['symbol'];need(row['kind']in('method','invokedynamic'),'Unknown frontier must not be silently discarded')
            need(symbol not in facts or facts[symbol]==row,'Conflicting complete source frontier records')
            facts[symbol]=row
            if row['kind']=='invokedynamic':contracts[symbol]=row;continue
            match=re.fullmatch(r'boom_m(\d+)',symbol)
            need(match is not None,'Method frontier requires an original method identity')
            requests.add(int(match[1]))
    roots=[];native=[];provided=[];retained=[];cache={}
    for uid in sorted(requests):
        need(uid in owners,'Frontier method is outside the locked original namespace')
        row,slot=owners[uid];symbol='boom_m'+str(uid)
        need(not row['origin'].get('generated')and row['origin']['loader']in('bootstrap','platform','vanilla-application'),
             'Only locked original built-in source domains are admitted')
        if str(uid)in selected:
            need(symbol in functions and symbol+'_body'in functions and all(re.fullmatch('[0-9a-f]{64}',functions[n])for n in [symbol,symbol+'_body']),
                 'Selected original Java entry must retain complete source-owned entry and body')
            need(selected[str(uid)]['class_id']==row['id'],'Selected original method owner differs')
            retained.append(uid);continue
        if symbol in current_symbols:
            provided.append(uid);continue
        cid=row['id']
        if cid not in cache:
            blob=read_class(row)
            need(isinstance(blob,bytes)and hashlib.sha256(blob).hexdigest()==row['origin']['sha256'],
                 'Every original frontier Class digest must agree')
            raw=I.Source(blob)
            need((raw.name,raw.access,raw.parent,raw.interfaces)==(row['name'],row['access'],row['superclass'],row['interfaces'])and
                 len(raw.methods)==len(row['method_ids']),'Whole original frontier Class inventory required')
            cache[cid]=raw
        raw=cache[cid];method=raw.methods[slot];code=raw.code(method)
        fact=dict(Class=cid,UID=uid,Class_name=row['name'],Class_SHA256=row['origin']['sha256'],
            declared_slot=slot,name=method['name'],descriptor=method['descriptor'],access=method['access'],loader=row['origin']['loader'])
        if code is None:
            need(method['access']&0x500,'Absent original Code requires a real native or abstract declaration')
            native.append(dict(fact,native=bool(method['access']&0x100),abstract=bool(method['access']&0x400),
                assembly_emitted=False,runtime_admission_complete=False));continue
        need(not method['access']&0x500,'Original Code cannot be a native/abstract declaration')
        roots.append(dict(fact,Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),Code_bytes=len(code['bytes'])))
    return dict(verified=True,Source_only=True,original_method_roots=roots,already_Source_selected=retained,
        currently_provided_methods=provided,pending_native_or_abstract=native,
        pending_contracts=[contracts[k]for k in sorted(contracts)],all_frontier_method_requests=sorted(requests),
        no_manually_chosen_method_list=True,from_complete_unpruned_frontiers=True,
        original_Java_root_fixed_point=not roots,dependency_closure_complete=False,
        runtime_admission_complete=False,Native_executed=False,full_game_ready=False)
