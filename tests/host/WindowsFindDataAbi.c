/* Build/test metadata only. Never linked into the game runtime. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
_Static_assert(sizeof(void *) == 8, "Windows x64 required");
#define ITEM(name,value) printf("\"%s\":%zu,",name,(size_t)(value))
int main(void) {
    printf("{");
    ITEM("pointer_bytes",sizeof(void *));
    ITEM("wchar_bytes",sizeof(WCHAR));
    ITEM("WIN32_FIND_DATAW.bytes",sizeof(WIN32_FIND_DATAW));
    ITEM("WIN32_FIND_DATAW.dwFileAttributes",offsetof(WIN32_FIND_DATAW,dwFileAttributes));
    ITEM("WIN32_FIND_DATAW.cFileName",offsetof(WIN32_FIND_DATAW,cFileName));
    ITEM("WIN32_FIND_DATAW.cFileName_units",sizeof(((WIN32_FIND_DATAW *)0)->cFileName)/sizeof(WCHAR));
    ITEM("ERROR_NO_MORE_FILES",ERROR_NO_MORE_FILES);
    ITEM("ERROR_INVALID_HANDLE",ERROR_INVALID_HANDLE);
    ITEM("ERROR_TOO_MANY_OPEN_FILES",ERROR_TOO_MANY_OPEN_FILES);
    printf("\"probe_complete\":true}\n");
    return 0;
}
