/* Build/test metadata probe only. Never linked into the game runtime. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stddef.h>
#include <stdio.h>

_Static_assert(sizeof(void *) == 8, "x64 SDK required");
_Static_assert(sizeof(WCHAR) == 2, "Windows UTF-16 required");
#define ITEM(name, value) printf("\"%s\":%zu,", name, (size_t)(value))
#define FIELD(type, member) ITEM(#type "." #member, offsetof(type, member))

int main(void) {
    printf("{");
    ITEM("pointer_bytes", sizeof(void *));
    ITEM("wchar_bytes", sizeof(WCHAR));
    ITEM("MIB_IF_ROW2.bytes", sizeof(MIB_IF_ROW2));
    FIELD(MIB_IF_ROW2, InterfaceLuid);
    FIELD(MIB_IF_ROW2, InterfaceIndex);
    FIELD(MIB_IF_ROW2, Description);
    ITEM("MIB_IF_ROW2.Description_units", sizeof(((MIB_IF_ROW2 *)0)->Description) / sizeof(WCHAR));
    FIELD(MIB_IF_TABLE2, Table);
    FIELD(MIB_UNICASTIPADDRESS_TABLE, Table);
    ITEM("MIB_UNICASTIPADDRESS_ROW.bytes", sizeof(MIB_UNICASTIPADDRESS_ROW));
    FIELD(MIB_UNICASTIPADDRESS_ROW, Address);
    FIELD(MIB_UNICASTIPADDRESS_ROW, InterfaceLuid);
    FIELD(MIB_UNICASTIPADDRESS_ROW, OnLinkPrefixLength);
    FIELD(MIB_UNICASTIPADDRESS_ROW, DadState);
    FIELD(MIB_ANYCASTIPADDRESS_TABLE, Table);
    ITEM("MIB_ANYCASTIPADDRESS_ROW.bytes", sizeof(MIB_ANYCASTIPADDRESS_ROW));
    FIELD(MIB_ANYCASTIPADDRESS_ROW, Address);
    FIELD(MIB_ANYCASTIPADDRESS_ROW, InterfaceLuid);
    ITEM("SOCKADDR_INET.bytes", sizeof(SOCKADDR_INET));
    FIELD(SOCKADDR_IN, sin_family);
    FIELD(SOCKADDR_IN, sin_addr);
    FIELD(SOCKADDR_IN6, sin6_family);
    FIELD(SOCKADDR_IN6, sin6_addr);
    FIELD(SOCKADDR_IN6, sin6_scope_id);
    ITEM("AF_INET", AF_INET);
    ITEM("AF_INET6", AF_INET6);
    ITEM("AF_UNSPEC", AF_UNSPEC);
    ITEM("IpDadStatePreferred", IpDadStatePreferred);
    ITEM("IpDadStateDeprecated", IpDadStateDeprecated);
    ITEM("NDIS_IF_MAX_STRING_SIZE", NDIS_IF_MAX_STRING_SIZE);
    printf("\"probe_complete\":true}\n");
    return 0;
}
