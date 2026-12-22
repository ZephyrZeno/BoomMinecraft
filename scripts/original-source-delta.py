"""Inspect original Java selection deltas and replay their cached ASM source.

The previous full Source proof is historical evidence for its own manifest.
This library checks unchanged old facts, inventories additions, and projects
only new original compiler procedures. It does not select new Java, run Sources,
assemble, link, execute a VM, or certify a complete runtime graph. Class/static
cells, invocation-site updates, literal/handler/dispatch data and diagnostic
complements remain explicit metadata work in the returned delta.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tomllib
import zipfile


def installed_root():
    for root in Path(__file__).resolve().parents:
        cargo=root/'Cargo.toml'
        if cargo.is_file() and (root/'scripts/batch-source.py').is_file():
            with cargo.open('rb') as stream:
                if tomllib.load(stream).get('package',{}).get('name')=='boom-minecraft':return root
    raise ValueError('Installed original compiler root unavailable')


ROOT=installed_root()
IDENTITIES=('batch','plan','source_input_fingerprint','source_classes_sha256','batch_ir_identity','source_batch_summary_sha256',
    'runtime_provider_packs','runtime_frame_overlay','objects','source_frame_abi','selected_provider_native_root_spans')
MAPS=('selected_methods','selected_function_sha256','selected_Class_literals','selected_dispatch_sites','selected_dispatch_tables',
    'selected_dispatch_data_sha256','selected_String_concat_sites','selected_concat_data_sha256','selected_handler_data_sha256',
    'selected_array_clone_contracts','selected_native_methods','selected_Class_core_natives','selected_String_intern_natives',
    'selected_property_natives','selected_Class_bootstrap_natives','selected_Unsafe_natives','selected_VM_natives',
    'selected_Runtime_resource_natives','selected_bitcast_natives','selected_Unsafe_field_natives','selected_Unsafe_memory_natives',
    'selected_Class_lookup_natives','selected_caller_natives','selected_runtime_provider_natives')


def require(value,message):
    if not value:raise ValueError(message)


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb') as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def checked(ref):
    current=artifact(ref['path']);expected=ref['digest']
    require(all(current['digest'][k]==expected[k] for k in ('size','sha256')),'Changed source artifact: '+ref['path'])
    if 'sha1' in expected:
        with Path(current['path']).open('rb') as stream:
            require(hashlib.file_digest(stream,'sha1').hexdigest()==expected['sha1'],'Changed source SHA1: '+ref['path'])
    return Path(current['path'])


def source_difference(previous,current):
    """Return additions while rejecting changed old source/code/map identities."""
    require(isinstance(previous,dict) and isinstance(current,dict),'Original selections must be dictionaries')
    for selection in (previous,current):
        require(isinstance(selection.get('selected_classes'),list) and
            isinstance(selection.get('selected_methods'),dict) and isinstance(selection.get('selected_function_sha256'),dict),
            'Complete original selection dictionaries required')
    for key in IDENTITIES:
        require(key in previous and key in current,'Missing original identity: '+key)
        require(previous[key]==current[key],'Original identity changed: '+key)
    old={r['class_id']:r for r in previous['selected_classes']}
    new={r['class_id']:r for r in current['selected_classes']}
    require(len(old)==len(previous['selected_classes']) and len(new)==len(current['selected_classes']),'Duplicate selected Class')
    require(all(new.get(k)==v for k,v in old.items()),'An old original Class state changed')
    additions={}
    for key in MAPS:
        a,b=previous.get(key,{}),current.get(key,{})
        require(isinstance(a,dict) and isinstance(b,dict),'Expected original source map: '+key)
        require(all(k in b and b[k]==v for k,v in a.items()),'Old source-map fact changed: '+key)
        additions[key]={k:v for k,v in b.items() if k not in a}
    new_classes=[new[k] for k in sorted(new.keys()-old.keys())]
    roots=lambda rows:sum(1+sum(f['reference'] for f in r['fields']) for r in rows)
    return dict(schema=1,verified_unchanged_prefix_and_explicit_additions=True,
        old_original_method_count=len(previous['selected_methods']),old_original_function_count=len(previous['selected_function_sha256']),
        new_Class_states=new_classes,new_method_ids=sorted(map(int,additions['selected_methods'])),
        new_original_function_sha256=additions['selected_function_sha256'],source_map_additions=additions,
        source_map_added_counts={k:len(v) for k,v in additions.items()},
        ordinary_root_cells_before=roots(old.values()),ordinary_root_cells_after=roots(new.values()),
        new_static_reference_fields=[dict(class_id=r['class_id'],field=f) for r in new_classes for f in r['fields'] if f['reference']],
        new_static_scalar_fields=[dict(class_id=r['class_id'],field=f) for r in new_classes for f in r['fields'] if not f['reference']],
        removed_diagnostic_symbols=sorted(set(previous['unprovided_diagnostic_symbols'])-set(current['unprovided_diagnostic_symbols'])),
        new_diagnostic_symbols=sorted(set(current['unprovided_diagnostic_symbols'])-set(previous['unprovided_diagnostic_symbols'])),
        changed_top_level_keys=[k for k in sorted(set(previous)|set(current)) if previous.get(k)!=current.get(k)],
        constructor_invocation_sites=dict(before=previous.get('constructor_invocation_sites'),after=current.get('constructor_invocation_sites')),
        provider_selection_sites=dict(before=previous.get('provider_selection_sites'),after=current.get('provider_selection_sites')),
        original_numeric_namespaces_unchanged=True,new_full_Source_verification_claimed=False,
        metadata_and_diagnostic_integration_required=True,complete_runtime_graph=False)


def module(name):
    spec=importlib.util.spec_from_file_location('original_source_delta_'+name.replace('-','_'),ROOT/'scripts'/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


_catalog_features={}


def _archive_runtime_feature(summary):
    """Bind MR-JAR selection to the same locked JDK as the source epoch."""
    catalog=summary['frames']['original_system_catalog'];path=checked(catalog)
    digest=catalog.get('digest',catalog);key=(str(path),digest['size'],digest['sha256'])
    if key not in _catalog_features:
        obj=json.loads(path.read_bytes())['classes']['java.lang.Object']
        require(obj['source_id']=='jdk:java.base' and obj['binary_name']=='java.lang.Object' and
                obj['java_class_major']>=53,'Locked JDK feature identity required for multi-release archive')
        _catalog_features[key]=obj['java_class_major']-44
    return _catalog_features[key],catalog


def _manifest_main(raw):
    """Read only main attributes, preserving manifest continuation semantics."""
    attributes={};current=None
    for line in raw.replace(b'\r\n',b'\n').replace(b'\r',b'\n').split(b'\n'):
        if not line:break
        if line.startswith(b' '):
            require(current is not None,'Manifest continuation has no header')
            attributes[current]+=line[1:]
        else:
            name,separator,value=line.partition(b': ')
            require(separator and name and all(32<ch<127 for ch in name),'Invalid manifest main header')
            current=name.lower()
            require(current not in attributes,'Duplicate manifest main header')
            attributes[current]=value
    return attributes


def _original_archive_entry(summary,cls,archive):
    """Resolve the exact highest eligible MR entry, never a host filesystem path."""
    entry=cls['origin']['jar_entry'];base=cls['name']+'.class'
    pattern=r'META-INF/versions/([1-9][0-9]*)/'+re.escape(base)
    require(entry==base or re.fullmatch(pattern,entry),'Original application Class entry differs')
    names=archive.namelist();candidates=[]
    for name in names:
        match=re.fullmatch(pattern,name)
        if match and int(match[1])>=9:candidates.append((int(match[1]),name))
    refs=[];selected=base
    if candidates or entry!=base:
        require(names.count('META-INF/MANIFEST.MF')<=1,'Duplicate original manifest entry')
        main=_manifest_main(archive.read('META-INF/MANIFEST.MF'))if 'META-INF/MANIFEST.MF'in names else{}
        enabled=main.get(b'multi-release',b'').lower()==b'true'
        require(entry==base or enabled,'Versioned Class requires main Multi-Release: true')
        if enabled:
            feature,catalog=_archive_runtime_feature(summary);refs.append(catalog)
            eligible=[row for row in candidates if row[0]<=feature]
            if eligible:selected=max(eligible)[1]
    require(entry==selected,'Original application Class is not the highest eligible multi-release entry')
    require(names.count(entry)==1,'One exact original archive Class entry required')
    return entry,refs


def original_class(summary,cls):
    """Read a locked original Class and return every backing input reference.

    Application Classes come from their original JAR, never the JDK image.
    This is a build-time byte reader; parsing and Code admission follow in
    project_code. Generated/transformed Classes require a different pipeline.
    """
    origin=cls['origin']
    require(not origin.get('generated') and not origin.get('transformed'),
            'Original untransformed Class required')
    source=origin['source_id']
    if source.startswith('jdk:'):
        catalog=summary['frames']['original_system_catalog']
        directory=(checked(catalog).parent/'image').resolve()
        path=(directory/origin['jar_entry']).resolve()
        require(path.is_relative_to(directory),'Original Class escaped system image')
        require(origin['jar_entry'].startswith(source.removeprefix('jdk:')+'/'),
                'Original system Class module differs')
        backing=artifact(path);blob=checked(backing).read_bytes();inputs=[catalog,backing]
    else:
        backing=summary['frames'].get('original_input_files',{}).get(source)
        require(isinstance(backing,dict),'Original application archive is not locked')
        with zipfile.ZipFile(checked(backing)) as archive:
            entry,additional=_original_archive_entry(summary,cls,archive);blob=archive.read(entry)
        inputs=[backing,*additional]
    require(len(blob)>=8 and blob[:4]==bytes.fromhex('cafebabe') and
            int.from_bytes(blob[6:8],'big')==origin['java_class_major'] and
            hashlib.sha256(blob).hexdigest()==origin['sha256'],'Original Class bytes or version changed')
    return blob,inputs


def project_code(summary,classes,current,delta):
    """Re-read original Class/Code and cached self-backend procedures, not plans' text."""
    require(delta['verified_unchanged_prefix_and_explicit_additions'],'Checked source difference required')
    B,D,C=module('batch-source'),module('select-batch-dispatch'),module('normal-lambda-source')
    catalog={row['id']:row for row in classes}
    require(len(catalog)==len(classes),'Duplicate original Class IDs')
    cache=B.Sources();methodrows=delta['source_map_additions']['selected_methods'];wanted={r['class_id'] for r in methodrows.values()}
    methods={};inputs=[]
    for shard in summary['shards']:
        if not wanted:break
        names={f'classes/{i:06}.json':i for i in wanted}
        with zipfile.ZipFile(shard['zip']['path']) as archive:
            selected=set(archive.namelist())&set(names)
            if not selected:continue
            inputs.append(shard['zip']);checked(shard['zip'])
            for name in sorted(selected):
                owner=json.loads(archive.read(name));ident=names[name];cls=catalog[ident]
                require(owner['source_sha256']==cls['origin']['sha256'],'Cached original Class identity differs')
                blob,original_inputs=original_class(summary,cls);inputs.extend(original_inputs)
                require(hashlib.sha256(blob).hexdigest()==cls['origin']['sha256'],'Original Class bytes changed')
                raw=C.I.Source(blob)
                require(raw.name==cls['name'] and len(raw.methods)==len(cls['method_ids']),'Original Class method inventory differs')
                original={mid:m for mid,m in zip(cls['method_ids'],raw.methods)}
                for m in owner['methods']:
                    row=methodrows.get(str(m['id']))
                    if row is None:continue
                    body=raw.code(original[m['id']])
                    require(row['class_id']==ident and (row['name'],row['descriptor'])==(m['name'],m['descriptor'])==
                        (original[m['id']]['name'],original[m['id']]['descriptor']),'Selected original member identity differs')
                    require(body and hashlib.sha256(body['bytes']).hexdigest()==row['code_sha256']==m['code_sha256'] and
                        row['source_sha256']==cls['origin']['sha256'] and m['assembly_emitted'] and m['operand_verified'] and
                        m['stage']=='assembly_emitted_unlinked' and m['diagnostic'] is None,'Original Code/cached backend provenance differs')
                    unit=next(u for u in shard['units'] if u['id']==m['assembly_unit'])
                    checked(unit['assembly']);inputs.append(unit['assembly'])
                    methods[m['id']]=dict(selection=row,cached=m,unit=unit,original_Class=cls['origin'])
                wanted.remove(ident)
    require(not wanted and set(methods)==set(map(int,methodrows)),'Missing original cached method')
    with zipfile.ZipFile(checked(summary['class_state']['index'])) as archive:
        states={r['class_id']:r for line in archive.open('classes.jsonl') if (r:=json.loads(line))}
    inputs.append(summary['class_state']['index']);dispatch=D.Dispatch(summary['dispatch'],cache)
    fragments=[];lineage=[];new_class_ids={r['class_id'] for r in delta['new_Class_states']}
    for symbol,sha in delta['new_original_function_sha256'].items():
        if match:=re.fullmatch(r'boom_m(\d+)(?:_body)?',symbol):
            ident=int(match[1]);require(ident in methods,'Procedure has no selected original Code')
            origin=methods[ident]['unit']['assembly'];kind='original_Java_method'
        elif match:=re.fullmatch(r'boom_batch_initialize_(\d+)',symbol):
            ident=int(match[1]);require(ident in new_class_ids,'Unexpected initializer outside newly selected Classes')
            origin=summary['class_state']['units'][states[ident]['assembly_unit']]['assembly'];kind='original_generated_Class_initializer'
        elif symbol in current['selected_dispatch_sites']:
            origin=artifact(dispatch.path(current['selected_dispatch_sites'][symbol]));kind='original_ordinary_dispatch_thunk'
        elif symbol in current['selected_String_concat_sites']:
            site=current['selected_String_concat_sites'][symbol]
            origin=summary['string_concat']['units'][site['assembly_unit']]['assembly'];kind='original_string_concat_thunk'
        elif symbol in current['selected_array_clone_contracts']:
            site=current['selected_array_clone_contracts'][symbol]
            require('from_original_code' not in site and type(site['assembly_unit']) is int
                    and 0 <= site['assembly_unit'] < len(summary['array_clone']['units']),
                    'Replayed clone requires its verified batch assembly')
            origin=summary['array_clone']['units'][site['assembly_unit']]['assembly'];kind='original_array_clone_thunk'
        else:raise ValueError('Unclassified new compiler function: '+symbol)
        path=checked(origin);inputs.append(origin);text=cache.function(path,symbol)
        require(hashlib.sha256(text.encode()).hexdigest()==sha,'Original cached complete procedure differs: '+symbol)
        fragments.append(text);lineage.append(dict(symbol=symbol,kind=kind,original_cached_assembly=origin,function_SHA256=sha,
            complete_procedure_byte_equal=True))
    body='\n'.join(fragments);exports=set(delta['new_original_function_sha256'])
    definitions=set(re.findall(r'(?m)^\s*(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)',body))
    calls=set(re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b',body));imports=set(re.findall(r'\bboom_\w+\b',body))-definitions
    assembly=('option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC' if name in calls else 'BYTE')+'\n' for name in sorted(imports))+
        ''.join('PUBLIC '+name+'\n' for name in sorted(exports))+'.code\n'+body+'\nEND\n').encode()
    require(set(B.procedure_spans(assembly))==exports,'Projected procedure inventory differs')
    unique={}
    for ref in inputs:
        path=str(checked(ref));prior=unique.setdefault(path,ref)
        require(all(prior['digest'][k]==ref['digest'][k] for k in ('size','sha256')) and
            not ('sha1' in prior['digest'] and 'sha1' in ref['digest'] and prior['digest']['sha1']!=ref['digest']['sha1']),
            'Conflicting cached source input')
        if 'sha1' in ref['digest']:unique[path]=ref
    return dict(assembly=assembly,exports=sorted(exports),imports=sorted(imports),methods=methods,procedures=lineage,inputs=list(unique.values()),
        handler_dispatch_concat_and_writable_Class_data_externally_owned=True,
        new_full_Source_verification_claimed=False,assembled=False,linked=False,executed=False)


def fresh_output(path):
    path=Path(path).absolute();require('..' not in path.parts,'Output traversal')
    require(any(path.is_relative_to(ROOT/key) for key in ('.boom','target','dist')),'Output must remain in ignored project artifacts')
    resolved=path.resolve()
    require(any(resolved.is_relative_to(ROOT/key) for key in ('.boom','target','dist')) and not path.exists(),'Fresh ignored output required')
    return path


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('previous','current','summary','classes'):
        p.add_argument('--'+key,type=Path,required=True);p.add_argument('--'+key+'-sha256',required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();output=fresh_output(a.output)
    refs={}
    for key in ('previous','current','summary','classes'):
        ref=artifact(getattr(a,key));require(ref['digest']['sha256']==getattr(a,key+'_sha256'),'Explicit source input differs: '+key);refs[key]=ref
    previous,current,summary=(json.loads(checked(refs[key]).read_bytes()) for key in ('previous','current','summary'))
    with checked(refs['classes']).open(encoding='utf-8') as stream:classes=[json.loads(line) for line in stream]
    require(refs['summary']['digest']['sha256']==previous['source_batch_summary_sha256'] and
        refs['classes']['digest']['sha256']==previous['source_classes_sha256'],'Original namespace inputs differ')
    delta=source_difference(previous,current);projected=project_code(summary,classes,current,delta)
    for ref in refs.values():checked(ref)
    output.mkdir(parents=True);(output/'code.asm').write_bytes(projected['assembly'])
    del projected['assembly']
    result=dict(schema=1,verified_source_difference_and_cached_procedure_replay=True,producer=artifact(__file__),inputs=refs,
        source_delta=delta,code_projection=projected,assembly=artifact(output/'code.asm'),full_Source_or_machine_proof_claimed=False)
    (output/'source-delta.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(model=artifact(output/'source-delta.json'),assembly=result['assembly'],new_methods=delta['new_method_ids'],
        new_classes=[r['class_id'] for r in delta['new_Class_states']],new_functions=len(delta['new_original_function_sha256']))))


if __name__=='__main__':main()
