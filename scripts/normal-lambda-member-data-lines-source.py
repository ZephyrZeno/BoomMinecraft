"""Wrap long MHRM interface-holder DWORD lines without changing their data.

MASM limits source-line length. Only the bounded decimal DWORD list between
the two exact catalogue labels is touched; all values and outside bytes stay
identical. The offset-based inverse also handles repeated identical lines.
"""
import re

BEGIN='mhmm_interface_holders LABEL DWORD\n'
END='ALIGN 8\nmhmm_class_method_ranges LABEL DWORD\n'


def wrap(text):
    if text.count(BEGIN)!=1 or text.count(END)!=1:raise ValueError('Unique complete interface-holder section required')
    start=text.index(BEGIN)+len(BEGIN);end=text.index(END,start);body=text[start:end]
    output=[];edits=[];values=[];offset=start
    for line in body.splitlines(keepends=True):
        if re.fullmatch(r' DWORD [0-9]+(?:,[0-9]+)*\n',line)is None:raise ValueError('Only complete decimal DWORD data lines admitted')
        numbers=line[7:-1].split(',')
        if any(int(n)>0xffffffff for n in numbers):raise ValueError('DWORD value exceeds original storage width')
        values.extend(numbers)
        after=''.join(' DWORD '+','.join(numbers[i:i+16])+'\n'for i in range(0,len(numbers),16))if len(line)>512 else line
        if after!=line:edits.append(dict(offset=offset,before=line,after=after))
        output.append(after);offset+=len(after)
    replacement=''.join(output);result=text[:start]+replacement+text[end:]
    actual=[n for line in replacement.splitlines()for n in line[7:].split(',')]
    if actual!=values:raise ValueError('Every original interface-holder DWORD must remain exact')
    proof=dict(verified=True,edits=edits,interface_holders=len(values),wrapped_lines=len(edits),
        before_section_bytes=len(body),after_section_bytes=len(replacement),all_values_and_outside_bytes_exact=True,
        original_Class_and_method_selection_unchanged=True,game_instructions_changed=False)
    if restore(result,proof)!=text:raise ValueError('Whole Source inverse differs')
    return result,proof


def restore(text,proof):
    for edit in reversed(proof['edits']):
        at=edit['offset'];after=edit['after']
        if text[at:at+len(after)]!=after:raise ValueError('Exact formatting inverse required')
        text=text[:at]+edit['before']+text[at+len(after):]
    return text
