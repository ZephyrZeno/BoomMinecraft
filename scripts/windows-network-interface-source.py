"""Generate SDK-qualified ASM table access for original Windows getAll semantics.

This low-level owner captures real OS tables and views, not Java objects. getAll
admission additionally requires original constructors, layouts, arrays, strings,
exceptions and complete current runtime linkage.
"""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('netif_windows_Source_IO','original-source-delta.py');check=A.require;KERNEL=ROOT/'native/providers/network_interface_snapshot.asm.inc'
KEYS={'NIF_IF_ROW_BYTES':'MIB_IF_ROW2.bytes','NIF_IF_LUID':'MIB_IF_ROW2.InterfaceLuid','NIF_IF_INDEX':'MIB_IF_ROW2.InterfaceIndex','NIF_IF_DESCRIPTION':'MIB_IF_ROW2.Description','NIF_DESCRIPTION_UNITS':'MIB_IF_ROW2.Description_units','NIF_IF_TABLE_ROWS':'MIB_IF_TABLE2.Table','NIF_UNICAST_TABLE_ROWS':'MIB_UNICASTIPADDRESS_TABLE.Table','NIF_UNICAST_ROW_BYTES':'MIB_UNICASTIPADDRESS_ROW.bytes','NIF_UNICAST_LUID':'MIB_UNICASTIPADDRESS_ROW.InterfaceLuid','NIF_UNICAST_PREFIX':'MIB_UNICASTIPADDRESS_ROW.OnLinkPrefixLength','NIF_UNICAST_DAD':'MIB_UNICASTIPADDRESS_ROW.DadState','NIF_ANYCAST_TABLE_ROWS':'MIB_ANYCASTIPADDRESS_TABLE.Table','NIF_ANYCAST_ROW_BYTES':'MIB_ANYCASTIPADDRESS_ROW.bytes','NIF_ANYCAST_LUID':'MIB_ANYCASTIPADDRESS_ROW.InterfaceLuid','NIF_IPV4_ADDRESS':'SOCKADDR_IN.sin_addr','NIF_IPV6_ADDRESS':'SOCKADDR_IN6.sin6_addr','NIF_IPV6_SCOPE':'SOCKADDR_IN6.sin6_scope_id','NIF_AF_INET':'AF_INET','NIF_AF_INET6':'AF_INET6','NIF_DAD_PREFERRED':'IpDadStatePreferred','NIF_DAD_DEPRECATED':'IpDadStateDeprecated'}
SDK_X64_PROFILE={'MIB_IF_ROW2.bytes':1352,'MIB_IF_ROW2.InterfaceLuid':0,'MIB_IF_ROW2.InterfaceIndex':8,'MIB_IF_ROW2.Description':542,'MIB_IF_ROW2.Description_units':257,'MIB_IF_TABLE2.Table':8,'MIB_UNICASTIPADDRESS_TABLE.Table':8,'MIB_UNICASTIPADDRESS_ROW.bytes':80,'MIB_UNICASTIPADDRESS_ROW.InterfaceLuid':32,'MIB_UNICASTIPADDRESS_ROW.OnLinkPrefixLength':60,'MIB_UNICASTIPADDRESS_ROW.DadState':64,'MIB_ANYCASTIPADDRESS_TABLE.Table':8,'MIB_ANYCASTIPADDRESS_ROW.bytes':48,'MIB_ANYCASTIPADDRESS_ROW.InterfaceLuid':32,'SOCKADDR_IN.sin_addr':4,'SOCKADDR_IN6.sin6_addr':8,'SOCKADDR_IN6.sin6_scope_id':24}
def validate_abi(m):
    check(m.get('probe_complete')is True and m.get('pointer_bytes')==8 and m.get('wchar_bytes')==2,'Complete x64 Windows UTF-16 SDK probe required')
    check(all(type(m.get(key))is int and 0<=m[key]<=0x100000 for key in KEYS.values()),'Bounded exact integer SDK fields required')
    check(all(m.get(key)==value for key,value in SDK_X64_PROFILE.items()),'Independently probed Windows x64 SDK layout profile required')
    check(m['AF_UNSPEC']==0 and m['AF_INET']==2 and m['AF_INET6']==23 and m['IpDadStatePreferred']==4 and m['IpDadStateDeprecated']==3,'Original Windows address-family and DAD enum contract required')
    check(m['NDIS_IF_MAX_STRING_SIZE']==256 and m['MIB_IF_ROW2.Description_units']==257,'Original bounded Windows name/description arrays required')
    check(m['MIB_IF_ROW2.InterfaceLuid']==0 and m['MIB_IF_ROW2.InterfaceIndex']%4==0 and m['MIB_IF_ROW2.Description']%2==0 and m['MIB_IF_ROW2.Description']+514<=m['MIB_IF_ROW2.bytes'],'SDK interface fields must fit their actual row')
    for prefix in('MIB_IF_TABLE2','MIB_UNICASTIPADDRESS_TABLE','MIB_ANYCASTIPADDRESS_TABLE'):check(8<=m[prefix+'.Table']<=64 and m[prefix+'.Table']%8==0,'Padded SDK table row offset must be source-bound')
    for prefix in('MIB_UNICASTIPADDRESS_ROW','MIB_ANYCASTIPADDRESS_ROW'):
        check(m[prefix+'.Address']==0 and m[prefix+'.InterfaceLuid']%8==0 and m[prefix+'.InterfaceLuid']+8<=m[prefix+'.bytes']and m[prefix+'.bytes']%8==0,'SDK socket/LUID row bounds required')
    check(m['MIB_UNICASTIPADDRESS_ROW.OnLinkPrefixLength']<m['MIB_UNICASTIPADDRESS_ROW.bytes']and m['MIB_UNICASTIPADDRESS_ROW.DadState']+4<=m['MIB_UNICASTIPADDRESS_ROW.bytes'],'SDK unicast filter/prefix bounds required')
    check(m['SOCKADDR_INET.bytes']==28 and m['SOCKADDR_IN.sin_family']==m['SOCKADDR_IN6.sin6_family']==0 and m['SOCKADDR_IN.sin_addr']+4<=28 and m['SOCKADDR_IN6.sin6_addr']+16<=28 and m['SOCKADDR_IN6.sin6_scope_id']+4<=28,'Source socket-union access bounds required')
def snapshot_assembly(model):
    validate_abi(model);equ=''.join(name+' EQU '+str(model[key])+'\n'for name,key in KEYS.items());equ+='NIF_NAME_UNITS EQU '+str(model['NDIS_IF_MAX_STRING_SIZE']+1)+'\n'
    return 'option casemap:none\n'+equ+KERNEL.read_text(encoding='utf8')+'\nEND\n'
