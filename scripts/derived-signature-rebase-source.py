"""Pure capacity-only rebasing of complete readonly BSGN1 source records.

The caller supplies locked source/key/BSPC inputs and a separately verified
production canonicalizer. This module selects no Code, publishes no record and
changes no runtime guard. Assembly and linked-image admission remain separate.
"""
import hashlib
import re
import struct


def require(value,message):
    if not value:raise ValueError(message)


def _pool(model,sorts):
    require(model.get('schema')=='BSPC128_original_type_sorts_v1','Explicit BSPC128/1 source model required')
    cap=model['type_capacity'];ids=model['canonical_type_ids']
    require(type(cap)is int and 0<cap<2**32 and type(sorts)is bytes and len(sorts)==cap,'Exact bounded dense type sorts required')
    require(model['type_sort_table']['digest']['size']==cap and model['type_sort_table']['digest']['sha256']==hashlib.sha256(sorts).hexdigest(),
            'Dense type-sort source digest differs')
    require(model['maximum_parameter_slots']==255 and all(value<=10 for value in sorts),'Unsupported sort or slot contract')
    require(all(type(model[key])is int and 0<model[key]<2**64 for key in ('source_epoch','namespace_token')),
            'Explicit fixed source epoch/namespace required')
    refs=[ids[key]for key in ('Object','MemberName','NativeEntryPoint')];primitives=[ids[key]for key in 'ZBCSIJFDV']
    require(len(set(refs+primitives))==12 and all(type(i)is int and 0<=i<cap for i in refs+primitives),
            'Distinct canonical type IDs required')
    require(all(sorts[i]==1 for i in refs)and all(sorts[i]==n+2 for n,i in enumerate(primitives)),
            'Canonical type sorts differ')
    require(all(value<2 or i==primitives[value-2]for i,value in enumerate(sorts)),
            'Noncanonical primitive sort alias')
    return cap


def validate_extension(old_model,old_sorts,new_model,new_sorts):
    """Accept only capacity growth with unchanged old sort/identity meaning."""
    before=_pool(old_model,old_sorts);after=_pool(new_model,new_sorts)
    require(before<after and new_sorts[:before]==old_sorts,'Type capacity must grow with an exact old sort prefix')
    require(all(old_model[key]==new_model[key]for key in ('source_epoch','namespace_token','canonical_type_ids','maximum_parameter_slots')),
            'Source epoch, namespace or canonical identities changed')
    return before,after


def _record(raw,model,sorts):
    require(type(raw)is bytes and len(raw)>=64,'Complete BSGN1 bytes required')
    head=struct.unpack_from('<8I2Q2IQ',raw)
    magic,abi,header,used,kind,argc,slots,result,epoch,namespace,cap,record_kind,reserved=head
    require((magic,abi,header,used,epoch,namespace,cap,record_kind,reserved)==
            (0x4e475342,1,64,len(raw),model['source_epoch'],model['namespace_token'],len(sorts),1,0)and
            1<=kind<=5 and 1<=argc<=255 and used==64+4*argc,'BSGN1 header/namespace/capacity differs')
    args=list(struct.unpack_from('<'+'I'*argc,raw,64));ids=model['canonical_type_ids']
    tail=ids['NativeEntryPoint'if kind==5 else'MemberName'];values={ids[key]for key in ('Object','I','J','F','D')}
    require(args[-1]==tail and all(i in values for i in args[:-1])and result in values|{ids['V']},
            'Source key is not a complete canonical signature')
    require(all(type(i)is int and 0<=i<cap and sorts[i]!=0 for i in (*args,result)),
            'Source key contains an unprovided type')
    require(kind not in (1,3,4)or(argc>=2 and args[0]==ids['Object']),'Canonical reference receiver required')
    require(slots==sum(2 if i in (ids['J'],ids['D'])else 1 for i in args)<=255,'Canonical parameter slots differ')
    return kind,args,result


def _blocks(source):
    require(type(source)is bytes,'Original assembly bytes required')
    blocks={}
    pattern=rb'(?m)^([A-Za-z_][A-Za-z_0-9]*) LABEL BYTE\r?\n((?:[ \t]+BYTE [0-9]+(?:,[0-9]+)*\r?\n)+)'
    for match in re.finditer(pattern,source):
        name=match[1].decode('ascii');require(name not in blocks,'Duplicate byte-array source label')
        tokens=list(re.finditer(rb'[0-9]+',match[2]));values=[int(token[0])for token in tokens]
        require(all(value<=255 for value in values),'Source BYTE value exceeds uint8')
        blocks[name]=(bytes(values),[(match.start(2)+t.start(),match.start(2)+t.end())for t in tokens])
    return blocks


def project(source,keys,old_model,old_sorts,new_model,new_sorts,*,canonicalize):
    """Return new source and exact inverse evidence; never write or assemble.

    keys maps each complete BSGN1 source symbol to its verified original bytes.
    canonicalize(model, sorts, kind, arguments, result) returns production bytes.
    Every BSGN-magic byte declaration in the input must be covered, including
    repeated shapes with different labels. Unknown record versions are rejected.
    """
    before,after=validate_extension(old_model,old_sorts,new_model,new_sorts)
    require(isinstance(keys,dict)and keys and callable(canonicalize),'Explicit nonempty keys and canonicalizer required')
    require(all(isinstance(name,str)and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',name)for name in keys),
            'Explicit unique assembler key symbols required')
    blocks=_blocks(source);found={name for name,(raw,_)in blocks.items()if raw[:4]==b'BSGN'}
    require(found==set(keys),'Complete BSGN source-label coverage differs')
    edits=[];records=[];expected={}
    for name,old in keys.items():
        require(blocks[name][0]==old,'Original key bytes differ from their source declaration')
        kind,args,result=_record(old,old_model,old_sorts)
        require(canonicalize(old_model,old_sorts,kind,args,result)==old,'Production canonicalizer rejects the old complete key')
        new=canonicalize(new_model,new_sorts,kind,args,result)
        require(new==old[:48]+struct.pack('<I',after)+old[52:],
                'Production canonicalization changed more than capacity D48')
        _record(new,new_model,new_sorts);expected[name]=new
        for offset in range(48,52):
            if old[offset]!=new[offset]:
                start,end=blocks[name][1][offset];replacement=str(new[offset]).encode()
                edits.append(dict(start=start,end=end,before=source[start:end],after=replacement,symbol=name,record_byte_offset=offset))
        records.append(dict(symbol=name,bytes=len(old),kind=kind,arguments=args,result=result,
            old_sha256=hashlib.sha256(old).hexdigest(),new_sha256=hashlib.sha256(new).hexdigest(),
            only_record_D48_changed=True,old_and_new_production_canonicalization_exact=True))
    edits.sort(key=lambda row:row['start']);require(edits,'Capacity growth must change a source token')
    output=source
    for row in reversed(edits):output=output[:row['start']]+row['after']+output[row['end']:]
    restored=output;delta=0;inverse=[]
    for row in edits:
        at=row['start']+delta;inverse.append((at,at+len(row['after']),row['before']))
        delta+=len(row['after'])-len(row['before'])
    for start,end,value in reversed(inverse):restored=restored[:start]+value+restored[end:]
    require(restored==source,'Complete original source inverse differs')
    actual=_blocks(output)
    require(all(actual[name][0]==raw for name,raw in expected.items()),'Rebased source key encoding differs')
    proof=dict(schema='complete_BSGN1_capacity_rebase_v1',verified=True,old_capacity=before,new_capacity=after,
        key_count=len(records),keys=records,old_sort_prefix_exact=True,epoch_namespace_and_canonical_IDs_exact=True,
        complete_original_source_inverse=True,all_source_bytes_outside_D48_decimal_tokens_exact=True,
        original_source_sha256=hashlib.sha256(source).hexdigest(),source_sha256=hashlib.sha256(output).hexdigest(),
        source_edits=[{**row,'before':row['before'].decode(),'after':row['after'].decode()}for row in edits],
        selected_Code_classes_statics_roots_or_runtime_guards_changed=False,
        machine_or_runtime_admission=False,canonicalizer_identity_is_caller_obligation=True)
    return output,proof
