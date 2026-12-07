"""Resolve PE ordinal imports through the actual x64 SDK library and DLL exports.

This reads import/export metadata only. The caller must still verify every
generated import thunk and COFF relocation against the returned IAT address.
Specification: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
"""
import struct
def check(value,message):
    if not value:raise ValueError(message)
def short_imports(raw):
    check(raw.startswith(b'!<arch>\n'),'MS COFF archive required');at=8;rows=[]
    while at<len(raw):
        check(at+60<=len(raw)and raw[at+58:at+60]==b'`\n','Complete archive member header required');size=int(raw[at+48:at+58].decode('ascii').strip());start=at+60;end=start+size;check(end<=len(raw),'Complete archive member bytes required');blob=raw[start:end]
        if len(blob)>=20 and blob[:4]==b'\0\0\xff\xff':
            sig1,sig2,version,machine,stamp,data_bytes,ordinal,flags=struct.unpack_from('<4HII2H',blob)
            # Bigobj headers also share the signature; only version0 import
            # objects are admitted by this profile.
            if version==0:
                check(machine==0x8664 and flags>>5==0 and 20+data_bytes==len(blob),'Complete x64 short import object required');strings=blob[20:].split(b'\0');check(len(strings)>=3 and strings[-1]==b'','Terminated short import names required');name,dll=[s.decode('ascii')for s in strings[:2]];check(name and dll,'Named short import symbol and DLL required');name_type=(flags>>2)&7;import_type=flags&3;check(name_type<=4 and import_type<=2,'Supported short import type required')
                rows.append(dict(name=name,dll=dll.casefold(),ordinal=ordinal,name_type=name_type,import_type=import_type,member_header_offset=at,payload_offset=start))
        at=end+(size&1)
    check(at==len(raw),'Whole COFF archive parsed');return rows
def ascii_at(image,rva):
    start=image.offset(rva);stop=image.data.find(b'\0',start,start+65536);check(stop>=start,'Bounded terminated PE ASCII name required');return bytes(image.data[start:stop]).decode('ascii')
def ordinal_iats(image):
    rva,size=image.directories[1];at=rva;result={};descriptors=0
    while rva:
        check(descriptors<4096 and at+20<=rva+size,'Bounded complete PE import directory required');oft,stamp,forward,name,ft=struct.unpack('<5I',image.at(at,20))
        if not any((oft,stamp,forward,name,ft)):break
        dll=ascii_at(image,name).casefold();lookup=oft or ft;index=0
        while True:
            check(index<65536,'Bounded PE import lookup table required');value=struct.unpack('<Q',image.at(lookup+8*index,8))[0]
            if value==0:break
            if value>>63:
                ordinal=value&0x7fffffffffffffff;check(0<ordinal<=0xffff,'Ordinal import reserved bits must be zero');key=(dll,ordinal);check(key not in result,'Unique DLL/ordinal IAT identity required');result[key]=ft+8*index
            index+=1
        at+=20;descriptors+=1
    return result
def dll_exports(image):
    rva,size=image.directories[0];check(rva and size>=40,'DLL export directory required');fields=struct.unpack('<IIHH7I',image.at(rva,40));name,base,nfunc,nnames,functions,names,ordinals=fields[4:];check(0<nnames<=nfunc<=0x100000,'Bounded DLL export tables required');dll=ascii_at(image,name).casefold();result={}
    for i in range(nnames):
        name_rva=struct.unpack('<I',image.at(names+4*i,4))[0];index=struct.unpack('<H',image.at(ordinals+2*i,2))[0];check(index<nfunc,'Export name ordinal must reference a function slot');target=struct.unpack('<I',image.at(functions+4*index,4))[0];label=ascii_at(image,name_rva);check(target and label not in result,'Unique nonnull named DLL export required');result[label]=base+index
    return dll,result
def join(names,library,imports,dll,exports):
    check(names and len(names)==len(set(names)),'Unique nonempty requested ordinal symbols required');aliases={};facts=[]
    for name in names:
        rows=[r for r in library if r['name']==name];check(len(rows)==1,'Unique actual SDK short import required: '+name);row=rows[0];check(row['dll']==dll and row['name_type']==0 and row['import_type']==0,'Actual code import by ordinal must name the selected system DLL');ordinal=row['ordinal'];check(exports.get(name)==ordinal,'SDK ordinal must equal the current named system DLL export: '+name);key=(dll,ordinal);check(key in imports,'Actual PE must import the same DLL and ordinal: '+name);slot=imports[key];check(slot not in aliases.values(),'Distinct requested symbols must have distinct actual IAT slots');aliases[name]=slot;facts.append(dict(name=name,DLL=dll,ordinal=ordinal,IAT_RVA=slot,SDK_member_header_offset=row['member_header_offset']))
    return aliases,facts
def resolve(image,library_raw,system_image,names):
    library=short_imports(library_raw);imports=ordinal_iats(image);dll,exports=dll_exports(system_image);aliases,facts=join(names,library,imports,dll,exports)
    return aliases,dict(verified=True,rows=facts,SDK_short_imports_and_named_system_exports_and_actual_PE_ordinals_joined=True,generated_import_thunks_still_require_verification=True,PE_or_system_code_modified=False)
