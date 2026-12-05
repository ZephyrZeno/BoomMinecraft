"""Reconstruct selected exception tables from original Class Code and cached ASM."""
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('original_handler_source_delta','original-source-delta.py')
B=load('original_handler_cache','batch-source.py')
C=load('original_handler_Class','normal-lambda-source.py')
require=A.require


def project(sources,current,delta,code_projection):
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Checked original Source delta required')
    wanted=delta['source_map_additions']['selected_handler_data_sha256'];require(wanted,'Explicit nonempty selected handler cohort required')
    throwable=sources.lookup('bootstrap','java/lang/Throwable')
    require(throwable is not None and throwable['origin']['source_id']=='jdk:java.base','Original bootstrap Throwable required')
    cache=B.Sources();parts=[];facts=[];inputs=[];exports=[]
    for key,sha in sorted(wanted.items(),key=lambda row:int(row[0])):
        uid=int(key);selection=current['selected_methods'][key];cls=sources.classes[selection['class_id']];raw=sources.raw(cls)
        methods=[m for ident,m in zip(cls['method_ids'],raw.methods)if ident==uid];require(len(methods)==1,'Exact original handler method required')
        method=methods[0];code=raw.code(method)
        require(code is not None and code['handlers']and selection==dict(class_id=cls['id'],name=method['name'],descriptor=method['descriptor'],
            code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=cls['origin']['sha256']),'Exact selected original Class/Code identity required')
        matches=[v for k,v in code_projection['methods'].items()if str(k)==key]
        require(len(matches)==1,'One independently projected original handler method required');original=matches[0]
        require(original['selection']==selection and original['original_Class']==cls['origin'],'Independent original Code projection required')
        positions={op['pc']for op in C.I.stream(code['bytes'])};symbol='boom_handlers'+key;rows='boom_handler_rows'+key;resolved=[]
        text=f'.const\nALIGN 8\n{symbol} DWORD 045584348h, 1, {len(code["handlers"])}, 0\n'
        text+=f'    QWORD OFFSET {rows}, OFFSET boom_runtime_type_map, OFFSET boom_t{throwable["id"]}\n{rows} LABEL BYTE\n'
        for handler in code['handlers']:
            start,end,target=(handler[k]for k in ('start','end','target'))
            require(start in positions and target in positions and(end in positions or end==len(code['bytes']))and start<end,'Original handler boundaries must be instruction positions')
            catch=handler['catch_type'];target_class=sources.lookup(cls['origin']['loader'],catch)if catch is not None else None
            if catch is not None:
                require(target_class is not None and(throwable['id']==target_class['id']or throwable['id']in sources.types[target_class['id']]['ancestors']),
                    'Original loader-resolved catch type must be Throwable-compatible')
            operand='0'if target_class is None else'OFFSET boom_t'+str(target_class['id'])
            text+=f'    DWORD {start}, {end}, {target}, 0\n    QWORD {operand}\n'
            resolved.append(dict(handler,catch_type_id=None if target_class is None else target_class['id'],catch_origin=None if target_class is None else target_class['origin']))
        ref=original['unit']['assembly'];path=A.checked(ref);inputs.append(ref)
        require(cache.handler_table(path,uid)==text and hashlib.sha256(text.encode()).hexdigest()==sha==current['selected_handler_data_sha256'][key],
            'Complete original handler row order/data differ from the self-backend cache')
        parts.append(text);exports.append(symbol);facts.append(dict(UID=uid,original_Class=cls['origin'],Code_SHA256=selection['code_sha256'],handlers=resolved))
    body='\n'.join(parts);definitions=set(re.findall(r'^(boom_\w+) (?:LABEL|DWORD)\b',body,re.M));imports=sorted(set(re.findall(r'\bboom_\w+\b',body))-definitions)
    require(set(exports)<=definitions and not re.search(r'^\.(?:code|data\??)\b',body,re.M),'Exception tables are read-only data, never replacement Java Code')
    assembly='option casemap:none\n'+''.join('EXTERN '+name+':BYTE\n'for name in imports)+''.join('PUBLIC '+name+'\n'for name in exports)+body+'\nEND\n'
    return dict(assembly=assembly,exports=exports,imports=imports,methods=facts,inputs=inputs,original_handler_order_preserved=True,
        complete_cached_data_replay=True,writable_data=False,Code_emitted=False,Native_executed=False,full_game_ready=False)
