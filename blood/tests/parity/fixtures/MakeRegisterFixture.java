// Generates the DEX files behind blood/tests/parity/fixtures/registers.apk (see make-fixture.sh).
// The methods are not meant to run; they exist to give analyze_registers parameter layouts that
// the YouTube APKs lack (Compose, Kotlin $default, wide parameters, huge register frames).
//
//   java --class-path blood/build/dexscope.jar MakeRegisterFixture.java OUT_DIR
import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction10x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction11n;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction12x;
import com.android.tools.smali.dexlib2.immutable.instruction.ImmutableInstruction21t;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public class MakeRegisterFixture {
    static final int PUBLIC_STATIC = AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue();
    static final String COMPOSER = "Landroidx/compose/runtime/Composer;";
    static final String MARKER = "Lkotlin/jvm/internal/DefaultConstructorMarker;";
    static final String OBJECT = "Ljava/lang/Object;";
    static final String STRING = "Ljava/lang/String;";

    static List<Instruction> returnVoid() {
        return Collections.<Instruction>singletonList(new ImmutableInstruction10x(Opcode.RETURN_VOID));
    }

    static Method method(String cls, String name, int flags, int registers, List<Instruction> body, String... params) {
        List<MethodParameter> parameters = new ArrayList<>();
        for (String type : params) parameters.add(new ImmutableMethodParameter(type, null, null));
        return new ImmutableMethod(cls, name, parameters, "V", flags, null, null,
            new ImmutableMethodImplementation(registers, body, null, null));
    }

    static int words(String... params) {
        int total = 0;
        for (String type : params) total += (type.equals("J") || type.equals("D")) ? 2 : 1;
        return total;
    }

    static String[] concat(String[]... parts) {
        List<String> all = new ArrayList<>();
        for (String[] part : parts) all.addAll(Arrays.asList(part));
        return all.toArray(new String[0]);
    }

    static String[] repeat(String type, int count) {
        String[] result = new String[count];
        Arrays.fill(result, type);
        return result;
    }

    /** A static method whose frame is its parameters plus {@code locals} local registers. */
    static Method staticMethod(String cls, String name, int locals, String... params) {
        return method(cls, name, PUBLIC_STATIC, words(params) + locals, returnVoid(), params);
    }

    public static void main(String[] args) throws Exception {
        File out = new File(args[0]);
        out.mkdirs();
        String cls = "Lfix/Regs;";
        List<Method> methods = new ArrayList<>();

        // Safety analysis: a parameter copy, a wide copy, a branch, and a constant.
        List<Instruction> alias = Arrays.<Instruction>asList(
            new ImmutableInstruction12x(Opcode.MOVE_OBJECT, 0, 3),
            new ImmutableInstruction12x(Opcode.MOVE_WIDE, 1, 4),
            new ImmutableInstruction21t(Opcode.IF_EQZ, 6, 3),
            new ImmutableInstruction11n(Opcode.CONST_4, 0, 1),
            new ImmutableInstruction10x(Opcode.RETURN_VOID));
        methods.add(method(cls, "alias", PUBLIC_STATIC, 7, alias, OBJECT, "J", "I"));
        methods.add(method(cls, "inst", AccessFlags.PUBLIC.getValue(), 6, returnVoid(), "J", STRING));
        methods.add(method(cls, "none", PUBLIC_STATIC, 0, returnVoid()));
        methods.add(staticMethod(cls, "wideTail", 0, "I", "J"));
        methods.add(staticMethod(cls, "wideFirst", 2, "J", "I"));
        methods.add(staticMethod(cls, "types", 2, "Z", "B", "S", "C", "I", "F", "J", "D", "[I", STRING));
        methods.add(staticMethod(cls, "noParams", 1));
        methods.add(staticMethod(cls, "ManyParams", 3, repeat("I", 70)));

        // Compose layouts.
        methods.add(staticMethod(cls, "Compose1", 3, "I", STRING, COMPOSER, "I", "I"));
        methods.add(staticMethod(cls, "Compose2", 2, "I", "I", "I", "J", "I", "I", "I", "I", "I", "I", "I", "I", COMPOSER, "I", "I", "I"));
        methods.add(staticMethod(cls, "ComposeTight", 0, concat(repeat("I", 20), new String[] {COMPOSER}, repeat("I", 3))));
        methods.add(staticMethod(cls, "ComposeBig", 270, concat(repeat("I", 31), new String[] {"J", OBJECT}, new String[] {COMPOSER}, repeat("I", 6))));
        methods.add(staticMethod(cls, "ComposeNoMask", 1, "I", COMPOSER, "I"));
        methods.add(staticMethod(cls, "ComposeTwo", 1, COMPOSER, COMPOSER, "I"));
        methods.add(staticMethod(cls, "ComposeBadTrail", 1, "I", COMPOSER, STRING));
        methods.add(staticMethod(cls, "ComposeFewChanged", 1, COMPOSER));
        methods.add(staticMethod(cls, "ComposeWrongDefault", 1, "I", COMPOSER, "I", "I", "I"));

        // Kotlin default-argument layouts.
        methods.add(staticMethod(cls, "std$default", 2, "I", STRING, "I", OBJECT));
        methods.add(staticMethod(cls, "std2$default", 5, concat(repeat("I", 42), new String[] {OBJECT})));
        methods.add(staticMethod(cls, "ctor", 1, "I", MARKER));
        methods.add(staticMethod(cls, "ctor2", 1, "I", "I", MARKER));
        methods.add(staticMethod(cls, "ctorWide", 1, "J", "I", MARKER));
        methods.add(staticMethod(cls, "markerMid", 1, MARKER, "I"));
        methods.add(staticMethod(cls, "twoMarkers", 1, MARKER, MARKER));
        methods.add(staticMethod(cls, "nomask$default", 1, "I", STRING));
        methods.add(staticMethod(cls, "nomask3$default", 1));
        methods.add(staticMethod(cls, "tight$default", 0, concat(repeat("I", 20), new String[] {"I", OBJECT})));

        DexPool first = new DexPool(Opcodes.getDefault());
        first.internClass(new ImmutableClassDef(cls, AccessFlags.PUBLIC.getValue(), OBJECT, null, null, null, null, methods));

        List<Method> abstractMethods = new ArrayList<>();
        abstractMethods.add(new ImmutableMethod("Lfix/Abs;", "abs", Collections.<MethodParameter>emptyList(), "V",
            AccessFlags.PUBLIC.getValue() | AccessFlags.ABSTRACT.getValue(), null, null, null));
        abstractMethods.add(new ImmutableMethod("Lfix/Abs;", "nat", Collections.<MethodParameter>emptyList(), "V",
            AccessFlags.PUBLIC.getValue() | AccessFlags.NATIVE.getValue(), null, null, null));
        first.internClass(new ImmutableClassDef("Lfix/Abs;", AccessFlags.PUBLIC.getValue() | AccessFlags.ABSTRACT.getValue(),
            OBJECT, null, null, null, null, abstractMethods));
        List<Method> dup = Collections.singletonList(staticMethod("Lfix/Dup;", "run", 1, "I"));
        first.internClass(new ImmutableClassDef("Lfix/Dup;", AccessFlags.PUBLIC.getValue(), OBJECT, null, null, null, null, dup));
        first.writeTo(new FileDataStore(new File(out, "classes.dex")));

        DexPool second = new DexPool(Opcodes.getDefault());
        second.internClass(new ImmutableClassDef("Lfix/Dup;", AccessFlags.PUBLIC.getValue(), OBJECT, null, null, null, null, dup));
        second.writeTo(new FileDataStore(new File(out, "classes2.dex")));
    }
}
