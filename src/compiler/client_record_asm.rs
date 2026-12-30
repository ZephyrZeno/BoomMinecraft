//! MASM entry points for verified java.lang.runtime.ObjectMethods sites.
//! Each Java argument occupies one 64-bit slot, including long and double.
use super::{
    batch_concat::{self, Part, Plan},
    batch_literals::StringShape,
    client_records::{Component, Site, Target},
};
use std::fmt::Write;

fn display_plan(simple: &str, names: &[Vec<u16>], fields: &[Component]) -> Plan {
    let mut text = format!("{simple}[").encode_utf16().collect::<Vec<_>>();
    let mut parts = vec![];
    let mut arguments = vec![];
    for (index, (field, name)) in fields.iter().zip(names).enumerate() {
        if index > 0 {
            text.extend(", ".encode_utf16());
        }
        text.extend(name);
        text.push(b'=' as u16);
        parts.push(Part::Literal {
            utf16: std::mem::take(&mut text),
        });
        let d = &field.getter.descriptor;
        let operation = match d.as_str() {
            "B" | "S" | "I" => 1,
            "J" => 2,
            "Z" => 3,
            "C" => 4,
            _ => 5, // Object, array, float and double go through String.valueOf.
        };
        arguments.push(d.clone());
        parts.push(Part::Argument { index, operation });
    }
    text.push(b']' as u16);
    parts.push(Part::Literal { utf16: text });
    Plan {
        arguments,
        parts,
        conversions: vec![],
    }
}

// Java wrapper equality and hashing collapse NaN payloads, but preserve
// the sign of zero. Use integer operations so MXCSR cannot alter the bits.
fn canonicalize(desc: &str) -> &'static str {
    match desc {
        "F" => {
            " mov edx,eax\n and edx,7FFFFFFFh\n cmp edx,7F800000h\n mov edx,7FC00000h\n cmova eax,edx\n"
        }
        "D" => {
            " mov rdx,rax\n btr rdx,63\n mov r10,07FF0000000000000h\n cmp rdx,r10\n mov r10,07FF8000000000000h\n cmova rax,r10\n"
        }
        _ => "",
    }
}
fn load(desc: &str) -> &'static str {
    match desc {
        "B" => " movsx eax,BYTE PTR [rax]\n",
        "Z" => " movzx eax,BYTE PTR [rax]\n and eax,1\n",
        "C" => " movzx eax,WORD PTR [rax]\n",
        "S" => " movsx eax,WORD PTR [rax]\n",
        "F" | "I" => " mov eax,DWORD PTR [rax]\n",
        _ => " mov rax,QWORD PTR [rax]\n",
    }
}

struct Emitter<'a> {
    label: &'a str,
    guard: String,
    out: String,
    initialized: Option<usize>,
}
impl Emitter<'_> {
    fn ensure_class(&mut self, id: usize) {
        if self.initialized == Some(id) {
            return;
        }
        writeln!(self.out," lea rcx,boom_class{id}\n mov rdx,rbx\n call boom_class_ensure32\n{} test eax,eax\n jnz {}_zero",self.guard,self.label).unwrap();
        self.initialized = Some(id);
    }
    fn field(&mut self, f: &Component, receiver: &str, offset: usize, canonical: bool) {
        writeln!(self.out," mov rcx,{receiver}\n mov rdx,rbx\n call boom_field_map{}\n{} test rax,rax\n jz {}_bad",f.field_id,self.guard,self.label).unwrap();
        self.out.push_str(load(&f.getter.descriptor));
        if canonical {
            self.out.push_str(canonicalize(&f.getter.descriptor));
        }
        writeln!(self.out, " mov QWORD PTR [rsp+{offset}],rax").unwrap();
    }
    fn invoke(&mut self, t: &Target, offset: usize) {
        self.ensure_class(t.owner);
        write!(
            self.out,
            " mov rcx,rbx\n lea rdx,[rsp+{offset}]\n call boom_m{}\n{}",
            t.method, self.guard
        )
        .unwrap();
    }
    fn display(&mut self, fields: &[Component]) {
        // Load the final fields before starting any Java conversions.
        for (i, f) in fields.iter().enumerate() {
            self.field(f, "r12", 128 + i * 8, false);
        }
        for (i, f) in fields.iter().enumerate() {
            if let Some(t) = &f.target {
                let offset = 128 + i * 8;
                self.invoke(t, offset);
                writeln!(self.out, " mov QWORD PTR [rsp+{offset}],rax").unwrap();
            }
        }
        let l = self.label;
        writeln!(self.out," mov rcx,rbx\n lea rdx,[rsp+128]\n lea r8,{l}_display_pool\n call boom_java_concat\n{} jmp {l}_done",self.guard).unwrap();
    }
    fn hash(&mut self, fields: &[Component]) {
        self.out.push_str(" mov DWORD PTR [rsp+56],0\n");
        for f in fields {
            self.field(f, "r12", 64, true);
            if let Some(t) = &f.target {
                self.invoke(t, 64);
            } else {
                match f.getter.descriptor.as_str() {
                    "Z" => self
                        .out
                        .push_str(" test eax,eax\n mov eax,1237\n mov edx,1231\n cmovnz eax,edx\n"),
                    "D" | "J" => self
                        .out
                        .push_str(" mov rdx,rax\n shr rdx,32\n xor eax,edx\n"),
                    _ => {}
                }
            }
            self.out.push_str(
                " imul r10d,DWORD PTR [rsp+56],31\n add eax,r10d\n mov DWORD PTR [rsp+56],eax\n",
            );
        }
        writeln!(
            self.out,
            " mov eax,DWORD PTR [rsp+56]\n jmp {}_done",
            self.label
        )
        .unwrap();
    }
    fn equals(&mut self, fields: &[Component]) {
        let l = self.label;
        // The last getter is the outermost guard in makeEquals.
        for f in fields.iter().rev() {
            self.field(f, "r12", 64, true);
            self.field(f, "r13", 72, true);
            if let Some(t) = &f.target {
                self.invoke(t, 64);
                writeln!(self.out, " test eax,eax\n jz {l}_false").unwrap();
            } else {
                writeln!(self.out, " cmp rax,QWORD PTR [rsp+64]\n jne {l}_false").unwrap();
            }
        }
        writeln!(
            self.out,
            "{l}_true:\n mov eax,1\n jmp {l}_done\n{l}_false:\n xor eax,eax\n jmp {l}_done"
        )
        .unwrap();
    }
}

pub(super) fn body(s: &Site, owner: usize, shape: &StringShape) -> String {
    let l = &s.label;
    let op = s.source.name.as_str();
    let fields = &s.components;
    let cid = s.caller_class;
    let frame = (128 + 8 * fields.len()).div_ceil(16) * 16;
    let guard = format!(
        " cmp DWORD PTR [rbx],0\n jne {l}_zero\n cmp QWORD PTR [rbx+16],0\n jne {l}_zero\n"
    );
    let mut out = if op == "toString" {
        let plan = display_plan(&s.simple_name, &s.display_names, fields);
        batch_concat::pool(&format!("{l}_display"), &plan, shape)
    } else {
        String::new()
    };
    writeln!(
        out,
        ".code
{l} PROC FRAME
 push rbx
 .pushreg rbx
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,{frame}
 .allocstack {frame}
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 test rbx,rbx
 jz {l}_zero
{guard} test r12,r12
 jz {l}_bad"
    )
    .unwrap();
    if op == "equals" {
        out.push_str(" mov r13,QWORD PTR [r12+8]\n");
    }
    let mut e = Emitter {
        label: l,
        guard,
        out,
        initialized: None,
    };
    e.ensure_class(owner);
    e.out.push_str(" mov r12,QWORD PTR [r12]\n");
    if op == "equals" {
        writeln!(
            e.out,
            " cmp r12,r13
 je {l}_true
 test r13,r13
 jz {l}_false
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz {l}_bad
 mov rcx,r13
 lea rdx,boom_runtime_type_map
 lea r8,boom_t{cid}
 mov r9,rbx
 call boom_runtime_instanceof
{} test eax,eax
 jz {l}_false",
            e.guard
        )
        .unwrap();
    }
    writeln!(
        e.out,
        " test r12,r12
 jz {l}_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz {l}_bad
 mov rcx,r12
 lea rdx,boom_layout{cid}
 mov r8,rbx
 call boom_object_check
{} test rax,rax
 jz {l}_bad",
        e.guard
    )
    .unwrap();
    match op {
        "toString" => e.display(fields),
        "hashCode" => e.hash(fields),
        "equals" => e.equals(fields),
        _ => unreachable!("verified record operation"),
    }
    writeln!(
        e.out,
        "{l}_null:
 mov DWORD PTR [rbx],4
 jmp {l}_zero
{l}_bad:
 mov DWORD PTR [rbx],7
{l}_zero:
 xor eax,eax
{l}_done:
 add rsp,{frame}
 pop r13
 pop r12
 pop rbx
 ret
{l} ENDP"
    )
    .unwrap();
    e.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::classfile::MethodHandle;
    fn field(id: usize, d: &str) -> Component {
        Component {
            field_id: id,
            getter: MethodHandle {
                reference_kind: 1,
                owner: "x".into(),
                name: "a".into(),
                descriptor: d.into(),
                interface: false,
            },
            target: None,
        }
    }
    fn emitter() -> Emitter<'static> {
        Emitter {
            label: "site",
            out: String::new(),
            guard: "guard\n".into(),
            initialized: None,
        }
    }
    #[test]
    fn display_preserves_original_labels_and_concat_types() {
        let fields = ["B", "S", "I", "J", "Z", "C", "F", "D", "[I"]
            .iter()
            .enumerate()
            .map(|(i, d)| field(i, d))
            .collect::<Vec<_>>();
        let names = vec!["color".encode_utf16().collect(); fields.len()];
        let p = display_plan("X", &names, &fields);
        let lit = |s: &str| Part::Literal {
            utf16: s.encode_utf16().collect(),
        };
        assert_eq!(p.parts[0], lit("X[color="));
        assert_eq!(p.parts[2], lit(", color="));
        for (index, operation) in [1, 1, 1, 2, 3, 4, 5, 5, 5].into_iter().enumerate() {
            assert_eq!(p.parts[index * 2 + 1], Part::Argument { index, operation });
        }
        assert_eq!(display_plan("X", &[], &[]).parts, [lit("X[]")]);
    }
    #[test]
    fn canonical_nan_and_signed_small_fields_use_the_right_widths() {
        let fields = [
            field(10, "B"),
            field(20, "S"),
            field(30, "C"),
            field(40, "F"),
            field(50, "D"),
            field(60, "Z"),
        ];
        let mut e = emitter();
        e.hash(&fields);
        for ins in [
            "movsx eax,BYTE",
            "movsx eax,WORD",
            "movzx eax,WORD",
            "7FC00000h",
            "07FF8000000000000h",
            "shr rdx,32",
            "mov edx,1231",
        ] {
            assert!(e.out.contains(ins));
        }
        assert_eq!(e.out.matches("cmova ").count(), 2);
        let mut eq = emitter();
        eq.equals(&fields);
        assert_eq!(eq.out.matches("cmova ").count(), 4);
        assert!(
            eq.out.find("boom_field_map60").unwrap() < eq.out.find("boom_field_map10").unwrap()
        );
        assert_eq!(
            eq.out.matches("cmp rax,QWORD PTR [rsp+64]").count(),
            fields.len()
        );
    }
    #[test]
    fn reference_comparison_initializes_objects_only_after_primitive_guards() {
        let mut f = field(1, "[I");
        f.target = Some(Target {
            owner: 9,
            method: 8,
        });
        let mut eq = emitter();
        eq.equals(&[f, field(2, "Z")]);
        assert!(eq.out.find("jne site_false").unwrap() < eq.out.find("boom_class9").unwrap());
        assert_eq!(eq.out.matches("call boom_m8\n").count(), 1);
        assert!(eq.out.contains("lea rdx,[rsp+64]"));
    }
}
