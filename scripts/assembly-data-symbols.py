"""Single-call symbol sets for canonical LF MASM metadata source.

The supported syntax keeps a data symbol and its LABEL/storage keyword on the
same physical line. A symbol-only head followed through whitespace-only lines
by a storage keyword is rejected explicitly: the historical multiline regex
would accept that cross-line declaration. No assembly is rewritten here.
"""
import io
import re

_DEFINED=re.compile(r'^[^\S\n]*(boom_\w+|provider_\w+)[^\S\n]+(?:LABEL|QWORD|DWORD|WORD|BYTE)\b')
_SYMBOL_ONLY=re.compile(r'^[^\S\n]*(boom_\w+|provider_\w+)[^\S\n]*$')
_NEXT_KIND=re.compile(r'^[^\S\n]*(?:LABEL|QWORD|DWORD|WORD|BYTE)\b')
_REFERENCE=re.compile(r'\bboom_\w+\b')
_PUBLIC=re.compile(r'^PUBLIC (\w+)$')
_DECLARED=re.compile(r'^EXTERN (\w+):')
_EXTERN_LINE=re.compile(r'^EXTERN \w+:[^\n]+\n$')


def inventory(text):
    """Return exact legacy sets, rejecting unsupported cross-line definitions.

    ``defined`` and ``referenced`` use the source with complete legacy EXTERN
    lines removed. ``public`` and ``declared`` use the original source. A caller
    can share this immutable-source inventory between PUBLIC/export and import
    derivation; no result or file identity is cached across calls.
    """
    if not isinstance(text,str) or '\r' in text:
        raise ValueError('Canonical text with LF newlines required')
    defined=set();references=set();public=set();declared=set();pending=None;lines=0
    for physical in io.StringIO(text):
        lines+=1
        head=physical[:-1] if physical.endswith('\n') else physical
        match=_PUBLIC.fullmatch(head)
        if match:public.add(match[1])
        match=_DECLARED.match(head)
        if match:declared.add(match[1])
        # EXTERN removal happens before the historical definition/ref regexes.
        if _EXTERN_LINE.fullmatch(physical):continue
        if pending is not None and head.strip():
            if _NEXT_KIND.match(head):
                raise ValueError('Cross-line declaration is outside the line inventory ABI: '+pending)
            pending=None
        match=_DEFINED.match(head)
        if match:defined.add(match[1])
        match=_SYMBOL_ONLY.fullmatch(head)
        if match:pending=match[1]
        references.update(m[0] for m in _REFERENCE.finditer(head))
    return dict(defined=defined,referenced=references-defined,public=public,declared=declared,lines=lines)


def required_public(facts,code_imports,extra_symbols):
    wanted=(set(code_imports)&facts['defined'])|set(extra_symbols)
    if not wanted<=facts['defined']:raise ValueError('Requested data export is not defined')
    return sorted(wanted),sorted(wanted-facts['public'])


def new_imports(facts):
    return sorted(facts['referenced']-facts['declared'])
