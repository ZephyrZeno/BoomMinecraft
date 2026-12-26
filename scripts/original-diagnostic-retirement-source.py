"""Retire only canonical fulfilled fail stops using one immutable Source index.

No Java implementation is created here. The requested symbols come from the
verified original Code/factory projection. Every other Source byte is retained.
"""
import re

STUB=re.compile(r'^PUBLIC (boom_\w+)\n\1 PROC\n lea rdx,boom_diagnostic_row(\d+)\n'
    r' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n\1 ENDP\n',re.M)
PUBLIC=re.compile(r'^PUBLIC (boom_\w+)\n',re.M)


def retire(previous,symbols,*,factories,allowed_missing):
    # A set of COFF exports has no request order. Match the sorted replay
    # used by the linker, while preserving explicit sequences from callers.
    if isinstance(symbols, (set, frozenset)):
        symbols = sorted(symbols)
    if len(symbols)!=len(set(symbols))or not set(allowed_missing)<=set(factories)<=set(symbols):
        raise ValueError('Unique original symbols and explicit factory-only absence domain required')
    wanted=set(symbols);counts={};matches={}
    for match in PUBLIC.finditer(previous):
        if match[1]in wanted:counts[match[1]]=counts.get(match[1],0)+1
    for match in STUB.finditer(previous):
        if match[1]not in wanted:continue
        if match[1]in matches or counts.get(match[1])!=1:raise ValueError('Unique canonical diagnostic owner required')
        matches[match[1]]=match
    missing=[name for name in symbols if name not in matches]
    if any(name not in allowed_missing or counts.get(name,0)for name in missing):
        raise ValueError('Every fulfilled original symbol must be a canonical stop or an explicitly absent new factory')
    pieces=[];edits=[];at=0;removed=0
    for match in sorted(matches.values(),key=lambda m:m.start()):
        pieces.append(previous[at:match.start()]);edits.append(dict(offset=match.start()-removed,removed_Source=match[0],symbol=match[1]));removed+=len(match[0]);at=match.end()
    pieces.append(previous[at:]);candidate=''.join(pieces)
    retired=[dict(symbol=name,row=int(matches[name][2]),old_Source=matches[name][0],ordinary_factory=name in factories)for name in symbols if name in matches]
    proof=dict(verified=True,edits=edits,retired=retired,not_in_parent=missing,all_other_Source_bytes_preserved=True,
        requested_symbols=len(symbols),provided_methods_added=0,Source_only=True,Native_executed=False,full_game_ready=False)
    if restore(candidate,proof)!=previous:raise ValueError('Whole diagnostic retirement Source inverse differs')
    return candidate,proof


def restore(text,proof):
    pieces=[];cursor=0
    for edit in proof['edits']:
        at=edit['offset']
        if not cursor<=at<=len(text):raise ValueError('Retirement inverse offset outside Source')
        pieces.extend((text[cursor:at],edit['removed_Source']));cursor=at
    pieces.append(text[cursor:]);return ''.join(pieces)
