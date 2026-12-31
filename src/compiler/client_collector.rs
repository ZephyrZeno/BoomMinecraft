//! Verify JDK array collectors before admitting the original classfile.
//! The bound allocator and all array stores still run as translated Java.
use super::{ClassFile, JavaType};
use crate::compiler::symbolic::{Instruction, MethodType, Operand, decode_stream};
use anyhow::{Context, Result, bail, ensure};

fn literal(op: &Instruction, n: usize) -> bool {
    match op.opcode {
        0x03..=0x08 => usize::from(op.opcode - 3) == n,
        0x10 | 0x11 => op.operand == Operand::Immediate(n as i32),
        _ => false,
    }
}

pub(super) fn verify(class: &ClassFile) -> Result<()> {
    use super::local;
    const SPECIES: &str = "java/lang/invoke/BoundMethodHandle$Species_L";
    const HANDLE: &str = "java/lang/invoke/MethodHandle";
    let method = &class.methods[0];
    let sig = MethodType::parse(&method.descriptor)?;
    let object = JavaType::Object("java/lang/Object".into());
    let code = method.code.as_ref().context("Missing collector code")?;
    let slots = sig.parameter_slots();
    ensure!(
        sig.parameters.first() == Some(&object)
            && sig.result == object
            && (2..=255).contains(&slots)
            && usize::from(code.max_locals) >= slots + 2
            && code.handlers.is_empty(),
        "Invalid collector frame"
    );
    let args = &sig.parameters[1..];
    let ops = decode_stream(&code.bytes)?;
    let [
        receiver,
        species,
        field,
        save,
        load,
        cast,
        count,
        call,
        store,
        rest @ ..,
        result,
        ret,
    ] = ops.as_slice()
    else {
        bail!("Incomplete collector")
    };
    let index = |op: &Instruction| op.constant().context("Missing collector constant");
    ensure!(
        local(receiver, 0x19, 0x2a, 0)
            && species.opcode == 0xc0
            && class.constant_class(index(species)?)? == SPECIES
            && field.opcode == 0xb4
            && class.field_reference(index(field)?)?
                == (SPECIES.into(), "argL0".into(), "Ljava/lang/Object;".into())
            && local(save, 0x3a, 0x4b, slots)
            && local(load, 0x19, 0x2a, slots)
            && cast.opcode == 0xc0
            && class.constant_class(index(cast)?)? == HANDLE
            && literal(count, args.len())
            && call.opcode == 0xb6
            && class.constant_tag(index(call)?)? == 10
            && class.method_reference(index(call)?)?
                == (
                    HANDLE.into(),
                    "invokeBasic".into(),
                    "(I)Ljava/lang/Object;".into()
                )
            && local(store, 0x3a, 0x4b, slots + 1)
            && local(result, 0x19, 0x2a, slots + 1)
            && ret.opcode == 0xb0,
        "Wrong collector allocator or result"
    );

    // Only the first store needs a cast. The JDK keeps its typed array
    // reference in the same local and reloads it for subsequent elements.
    let [array, array_cast, dup, typed, stores @ ..] = rest else {
        bail!("Missing collector array")
    };
    ensure!(
        local(array, 0x19, 0x2a, slots + 1)
            && array_cast.opcode == 0xc0
            && dup.opcode == 0x59
            && local(typed, 0x3a, 0x4b, slots + 1)
            && stores.len() + 1 == args.len() * 4,
        "Wrong collector array temporary"
    );
    let ty = JavaType::field(&class.constant_class(index(array_cast)?)?)?;
    let JavaType::Array {
        dimensions,
        element,
    } = ty
    else {
        bail!("Collector requires an array")
    };
    let (input, kind, opcode) = match (dimensions, *element) {
        (1, JavaType::Boolean | JavaType::Byte) => (JavaType::Int, 0, 0x54),
        (1, JavaType::Char) => (JavaType::Int, 0, 0x55),
        (1, JavaType::Short) => (JavaType::Int, 0, 0x56),
        (1, JavaType::Int) => (JavaType::Int, 0, 0x4f),
        (1, JavaType::Long) => (JavaType::Long, 1, 0x50),
        (1, JavaType::Float) => (JavaType::Float, 2, 0x51),
        (1, JavaType::Double) => (JavaType::Double, 3, 0x52),
        _ => (object, 4, 0x53),
    };
    ensure!(
        usize::from(code.max_stack) >= 2 + input.slots(),
        "Short collector operand stack"
    );
    for (i, arg) in args.iter().enumerate() {
        let start = i * 4;
        ensure!(
            *arg == input
                && (i == 0 || local(&stores[start - 1], 0x19, 0x2a, slots + 1))
                && literal(&stores[start], i)
                && local(
                    &stores[start + 1],
                    0x15 + kind,
                    0x1a + kind * 4,
                    1 + i * input.slots()
                )
                && stores[start + 2].opcode == opcode,
            "Wrong collector input or array store at {i}"
        );
    }
    Ok(())
}
