"""Finite current-image normal-metafactory Source discovery.

No identity reservation, original bytecode rewrite or runtime execution occurs.
The caller supplies a locked original Sources view, selected Source and actual
diagnostic/object definitions. Class bytes are derived through published rules.
"""
import copy
import bisect
import hashlib
import importlib.util
from pathlib import Path
import re
import struct
import sys


def installed_root():
    for path in Path(__file__).resolve().parents:
        if(path/'Cargo.toml').is_file()and(path/'scripts/normal-lambda-shared-cp-source.py').is_file():return path
    raise ValueError('Installed normal Lambda Source root unavailable')


ROOT=installed_root()


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m;spec.loader.exec_module(m);return m


V=load('remainder666_existing_shared_verifier',ROOT/'scripts/verify-normal-lambda-shared-cp-source.py')
X,C,S,I=V.X,V.X.C,V.X.S,V.X.I
A=load('remainder666_existing_instance_lowering',ROOT/'scripts/normal-lambda-instance-assembly.py')


def require(ok,why):
    if not ok:raise ValueError(why)


def selected_instructions(selection,host,rows):
    result=[]
    for row in rows:
        expected=dict(class_id=host['id'],name=row['name'],descriptor=row['descriptor'],
            source_sha256=host['origin']['sha256'],code_sha256=row['code_sha256'])
        actual=selection['selected_methods'].get(str(row['method']))
        result.append(dict(source_instruction=row,selected_exact=actual==expected,
            entry_Source_SHA256=selection['selected_function_sha256'].get('boom_m'+str(row['method'])),
            body_Source_SHA256=selection['selected_function_sha256'].get('boom_m'+str(row['method'])+'_body')))
    return result


def discover(sources,selection,catalogue,remaining_symbols,*,prefixes,fulfilled_bindings):
    """Return per-site Source classifications; never consult selection.objects."""
    require(prefixes and all(isinstance(p,str)and p for p in prefixes),'Explicit finite original-name scope required')
    require(selection['source_batch_summary_sha256']==sources.base['batch_summary']['digest']['sha256']and
        selection['source_classes_sha256']==sources.base['source_classes']['digest']['sha256'],'Exact selected original source epoch')
    result=[];seen=set();skipped=0
    for row in catalogue['rows']:
        match=re.fullmatch(r'boom_batch_call_(\d+)_(\d+)_186',row.get('symbol',''))
        if row['category']!=3 or match is None:continue
        ident,constant=map(int,match.groups());key=(ident,constant)
        require(key not in seen,'Catalogue duplicates original indy binding');seen.add(key)
        host=sources.classes[ident]
        if not any(host['name'].startswith(p)for p in prefixes):skipped+=1;continue
        require(not host['origin'].get('generated')and row['class_id']==ident and row['source_sha256']==host['origin']['sha256'],
            'Diagnostic must identify the same locked original Class')
        binding=row['binding']
        require(binding['caller_class']==ident and binding['constant']==constant and binding['opcode']==186 and
            binding['label']==row['symbol'],'Exact catalogue source call identity')
        identity=dict(diagnostic_row=row['id'],binding=row['symbol'],class_id=ident,constant=constant,
            original_host_name=host['name'],original_origin=copy.deepcopy(host['origin']),observed_execution=False)
        if row['symbol']in fulfilled_bindings:
            result.append(dict(**identity,status='excluded_fulfilled_Source',fulfillment=copy.deepcopy(fulfilled_bindings[row['symbol']]),
                reason='Existing Source-owned factory; no duplicate batch Class or claim it already ran'));continue
        if row['symbol']not in remaining_symbols:
            result.append(dict(**identity,status='excluded_historical_actual',
                reason='Catalogue inventory row has no remaining actual diagnostic definition'));continue
        raw=sources.raw(host);require(raw.cp[constant][0]==18,'Exact original InvokeDynamic CP')
        bootstrap,nt=raw.cp[constant][1];tag,(name,descriptor)=raw.cp[nt]
        require(tag==12 and raw.text(descriptor)==binding['descriptor'],'Actual original CP descriptor matches catalogue')
        target,args=raw.bootstraps[bootstrap];handle=C.handle(raw,target)
        rows=X.occurrences(sources,host,constant);selected=selected_instructions(selection,host,rows)
        identity.update(bootstrap_index=bootstrap,bootstrap=handle,source_occurrences=rows,selected_original_callers=selected)
        if not any(r['selected_exact']for r in selected):
            result.append(dict(**identity,status='deferred_outside_selected_Java_closure',reason='No exact original occurrence in current selected Code'));continue
        if(handle['reference_kind'],handle['owner'],handle['name'],handle['descriptor'],handle['interface'])!=(
            6,C.BOOTSTRAP,'metafactory',C.DESCRIPTOR,False):
            result.append(dict(**identity,status='deferred_other_bootstrap',reason='Exact standard three-constant LambdaMetafactory protocol required'));continue
        try:
            contract=X.site(sources,host,constant);X.verify_contract(sources,contract)
            blob=X.generated_class(contract);class_proof=V.semantics(blob,contract)
            callers=X.selected_callers(sources,contract,selection)
        except(ValueError,AssertionError)as error:
            result.append(dict(**identity,status='deferred_Source_rule',reason=str(error),
                implementation=C.handle(raw,args[1])if len(args)>1 and raw.cp[args[1]][0]==15 else None));continue
        kind=contract['implementation']['reference_kind']
        discard=contract['implementation_result']if contract['instantiated_result']=='V'and contract['implementation_result']!='V'else None
        result.append(dict(**identity,status='Source_contract_and_Class_ready',contract=contract,Class_bytes=blob,
            independent_Class_semantics=class_proof,verified_selected_callers=callers,
            shape=dict(reference_kind=kind,captures=contract['captures'],SAM=contract['sam_descriptor'],
                instantiated=contract['instantiated_descriptor'],shared_occurrences=len(rows),discarded_result=discard),
            global_type_method_field_IDs_reserved=False,runtime_frontdoor_proof_pending=True))
    return dict(scope_original_name_prefixes=prefixes,rows=result,all_catalogue_original_indy_bindings=len(seen),
        skipped_outside_finite_scope=skipped,no_namespace_or_HCD_templates_reserved=True)


def dependency_symbols(plans,selection):
    """Conservative exact Source-selected recipes; actual symbol definitions decide."""
    needed=set();possible={}
    for plan in plans:
        if plan['status']!='Source_contract_and_Class_ready':continue
        contract=plan['contract'];target=contract['implementation_member'];kind=contract['implementation']['reference_kind']
        callers=[r['method']for r in X.instructions(contract)]
        needed.update('boom_m'+str(i)+suffix for i in callers for suffix in('','_body'))
        if kind==6:
            needed.update('boom_m'+str(target['method'])+suffix for suffix in('','_body'))
        else:
            labels=set()
            for site in selection['selected_dispatch_sites'].values():
                if site.get('resolved_method')==target['method']and site.get('opcode')=={5:182,9:185}[kind]and\
                    site.get('descriptor')==contract['implementation']['descriptor']and site.get('diagnostic')is None:
                    labels.add(site['label'])
            possible[plan['binding']]=sorted(labels);needed.update(labels)
    return needed,possible


def actual_definitions(path,wanted,*,sample_functions=True):
    """Read exact public COFF functions; excludes imports and old selection paths.

    This finite symbol inspection is not a replacement for complete COFF or PE
    admission. Byte samples are used only to establish ordinary dispatch-thunk
    source joins; no native instruction stream is used as a compiler backend.
    """
    raw=Path(path).read_bytes();require(len(raw)>=20,'Complete COFF header')
    machine,n,_,at,count,optional,_=struct.unpack_from('<HHIIIHH',raw)
    require(machine==0x8664 and optional==0 and 20+n*40<=at and at+count*18+4<=len(raw),'Regular bounded AMD64 COFF')
    strings=at+count*18;size=struct.unpack_from('<I',raw,strings)[0]
    require(size>=4 and strings+size==len(raw),'Exact COFF string-table bounds')
    sections={}
    for sid in range(1,n+1):
        off=20+40*(sid-1);name=raw[off:off+8].rstrip(b'\0').decode('ascii')
        _,_,length,data,reloc,_,nr,_,flags=struct.unpack_from('<IIIIIIHHI',raw,off+8)
        if flags&0x1000000:
            require(nr==65535 and reloc+10<=at,'Relocation overflow header')
            nr,si,k=struct.unpack_from('<IIH',raw,reloc);require(si==k==0,'Relocation overflow sentinel');nr-=1;reloc+=10
        require(not nr or reloc+nr*10<=at,'Bounded COFF relocations')
        sections[sid]=dict(name=name,length=length,data=data,reloc=reloc,count=nr,flags=flags&~0x1000000)
    def name_of(index):
        off=at+18*index;head=raw[off:off+8]
        if head[:4]==bytes(4):
            pos=struct.unpack_from('<I',head,4)[0];require(4<=pos<size,'Long symbol name offset')
            end=raw.find(b'\0',strings+pos,strings+size);require(end>=0,'Terminated symbol')
            return raw[strings+pos:end].decode('ascii')
        return head.rstrip(b'\0').decode('ascii')
    found={};i=0
    while i<count:
        off=at+18*i;value,sid,kind,storage,aux=struct.unpack_from('<IhHBB',raw,off+8)
        require(i+aux<count and sid<=n,'Complete primary and auxiliary symbol records')
        if sid>0 and storage==2 and kind==32:
            name=name_of(i)
            if name in wanted:
                require(name not in found,'Duplicate public function in one actual object')
                s=sections[sid];require(value<s['length']and s['data']+s['length']<=at and
                    s['flags']&0x20 and s['flags']&0x20000000,'Actual executable function byte bounds/section')
                record=dict(name=name,kind=kind,storage=storage,section=s['name'],offset=value)
                if sample_functions:
                    length=min(19,s['length']-value);sample=raw[s['data']+value:s['data']+value+length];relocs=[]
                    if 'relocations'not in s:
                        s['relocations']=[struct.unpack_from('<IIH',raw,s['reloc']+r*10)for r in range(s['count'])]
                        s['relocation_offsets']=[r[0]for r in s['relocations']]
                        require(s['relocation_offsets']==sorted(s['relocation_offsets']),'Ordered actual COFF relocations')
                    first=bisect.bisect_left(s['relocation_offsets'],value)
                    last=bisect.bisect_left(s['relocation_offsets'],value+length)
                    for ro,ri,rk in s['relocations'][first:last]:
                        require(ri<count,'Relocation symbol index');relocs.append(dict(offset=ro-value,kind=rk,target=name_of(ri)))
                    record.update(first19_hex=sample.hex(),sample_relocations=relocs)
                found[name]=record
        i+=aux+1
    return found


def bind_actual_frontdoor(plan,selection,definitions,diagnostic_object):
    contract=plan['contract'];kind=contract['implementation']['reference_kind'];target=contract['implementation_member']
    require(plan['status']=='Source_contract_and_Class_ready','Only a full original Source contract may bind')
    for row in X.instructions(contract):
        for suffix in('','_body'):
            symbol='boom_m'+str(row['method'])+suffix
            require(len(definitions.get(symbol,[]))==1,'Exact selected original caller entry/body not uniquely linked: '+symbol)
    if kind==6:
        chosen=selection['selected_methods'].get(str(target['method']))
        expected=dict(class_id=target['class_id'],name=target['name'],descriptor=target['descriptor'],
            source_sha256=target['class_sha256'],code_sha256=target['code_sha256'])
        require(chosen==expected,'Original static target not selected with exact Class/Code')
        targetdefs=[]
        for suffix in('','_body'):
            symbol='boom_m'+str(target['method'])+suffix
            require(len(definitions.get(symbol,[]))==1,'Original static target entry/body not uniquely linked: '+symbol)
            require(definitions[symbol][0]['object']!=diagnostic_object,'Static target cannot be a diagnostic stop stub')
            targetdefs.extend(definitions[symbol])
        return dict(kind='selected_original_static_Java',target=target,actual_definitions=targetdefs,
            transitive_Class_initialization_or_runtime_complete=False)
    available={name for name,rows in definitions.items()if len(rows)==1 and rows[0]['object']!=diagnostic_object}
    binding=A.original_dispatch(contract,selection,available)
    actual,=definitions[binding['label']];sample=bytes.fromhex(actual['symbol']['first19_hex'])
    require(len(sample)==19 and sample[:3]==b'\x4c\x8d\x05'and sample[7:10]==b'\x4c\x8d\x0d'and sample[14]==0xe9,
        'Actual selected ordinary dispatch Source wrapper shape differs')
    rels=actual['symbol']['sample_relocations']
    require(rels==[dict(offset=3,kind=4,target='boom_batch_vtable'+str(binding['site']['table'])),
        dict(offset=10,kind=4,target='boom_batch_vconstraints_'+binding['label'])],
        'Actual dispatch table/receiver-constraint symbol joins differ')
    table=binding['table']
    return dict(kind='selected_original_virtual_interface_thunk',binding=binding,actual_definition=actual,
        original_table_rows=len(table['rows']),deferred_table_rows=[r for r in table['rows']if r['error']],
        actual_receiver_type_observed=False,all_possible_receiver_targets_runtime_complete=False,
        abstract_declaration_called_directly=False)
