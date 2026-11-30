; Controlled read-only-source profile. Actual query/interner code is linked separately.
option casemap:none
.data
ALIGN 8
PUBLIC boom_mhn_virtual_pool
boom_mhn_virtual_pool BYTE 128 DUP(0)
PUBLIC boom_mhn_virtual_rows
boom_mhn_virtual_rows BYTE 8192 DUP(0)
PUBLIC boom_mhn_virtual_selectors
boom_mhn_virtual_selectors BYTE 16 DUP(0)
END
