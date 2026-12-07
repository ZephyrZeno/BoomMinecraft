/* Build/test-only Windows SDK metadata. Never linked into game code. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2ipdef.h>
#include <ipifcons.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stddef.h>
#include <stdio.h>

_Static_assert(sizeof(void *) == 8, "Windows x64 required");
_Static_assert(sizeof(WCHAR) == 2, "Windows UTF-16 required");
#define ITEM(name, value) printf("\"%s\":%zu,", name, (size_t)(value))
#define FIELD(type, member) ITEM(#type "." #member, offsetof(type, member))
int main(void) {
    printf("{");
    ITEM("pointer_bytes", sizeof(void *));
    ITEM("wchar_bytes", sizeof(WCHAR));
    ITEM("MIB_IF_ROW2.bytes", sizeof(MIB_IF_ROW2));
    FIELD(MIB_IF_ROW2, InterfaceIndex);
    FIELD(MIB_IF_ROW2, Type);
    FIELD(MIB_IF_ROW2, AccessType);
    FIELD(MIB_IF_ROW2, OperStatus);
    FIELD(MIB_IF_ROW2, AdminStatus);
    FIELD(MIB_IF_ROW2, Mtu);
    FIELD(MIB_IF_ROW2, PhysicalAddressLength);
    FIELD(MIB_IF_ROW2, PhysicalAddress);
    ITEM("MIB_IF_ROW2.PhysicalAddress_bytes", sizeof(((MIB_IF_ROW2 *)0)->PhysicalAddress));
    ITEM("IF_TYPE_SOFTWARE_LOOPBACK", IF_TYPE_SOFTWARE_LOOPBACK);
    ITEM("NET_IF_ACCESS_POINT_TO_POINT", NET_IF_ACCESS_POINT_TO_POINT);
    ITEM("NET_IF_ADMIN_STATUS_UP", NET_IF_ADMIN_STATUS_UP);
    ITEM("IfOperStatusUp", IfOperStatusUp);
    printf("\"probe_complete\":true}\n");
    return 0;
}
