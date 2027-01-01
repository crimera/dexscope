.class public Lfix/Values;
.super Ljava/lang/Object;
.source "Values.java"

# Static fields with an encoded initial value of every kind.
.field public static final aBool:Z = true
.field public static final aBoolFalse:Z = false
.field public static final aByte:B = 0x7ft
.field public static final aByteNeg:B = -0x80t
.field public static final aByteU:B = 0xfft
.field public static final aChar:C = 'x'
.field public static final aCharQuote:C = '\''
.field public static final aCharUni:C = '€'
.field public static final aShort:S = 0x7fffs
.field public static final aShortNeg:S = -0x8000s
.field public static final aShortU:S = 0xffffs
.field public static final anInt:I = 0x7fffffff
.field public static final anIntNeg:I = -0x80000000
.field public static final anIntU:I = 0xffffffff
.field public static final aLong:J = 0x7fffffffffffffffL
.field public static final aLongNeg:J = -0x8000000000000000L
.field public static final aLongU:J = 0xffffffffffffffffL
.field public static final aLongSmall:J = 0x1L
.field public static final aFloat:F = 3.14159f
.field public static final aFloatNeg:F = -0.5f
.field public static final aFloatNaN:F = NaNf
.field public static final aDouble:D = 2.718281828459045
.field public static final aDoubleNeg:D = -1.0e100
.field public static final aDoubleInf:D = Infinity
.field public static final aNull:Ljava/lang/Object; = null
.field public static final aString:Ljava/lang/String; = "hello"
.field public static final aStringEsc:Ljava/lang/String; = "quote\" backslash\\ newline\n tab\t cr\r nul-ish\u0001 end"
.field public static final aStringUni:Ljava/lang/String; = "café 中文 😀"
.field public static final aStringEmpty:Ljava/lang/String; = ""
.field public static final aType:Ljava/lang/Class; = Ljava/lang/String;
.field public static final anEnum:Lfix/Color; = .enum Lfix/Color;->GREEN:Lfix/Color;
.field public static final anIntArray:[I = {
    0x1,
    -0x2,
    0x3
}
.field public static final aStringArray:[Ljava/lang/String; = {
    "a",
    "b\"c",
    null
}
.field public static final aMixedArray:[Ljava/lang/Object; = {
    0x1,
    "two",
    Ljava/lang/Integer;,
    .enum Lfix/Color;->BLUE:Lfix/Color;,
    {
        0x1t,
        0x2t
    }
}
.field public static final aNested:Ljava/lang/Object; = .subannotation Lfix/Ann;
    name = "inner"
    count = 0x5
    colors = {
        .enum Lfix/Color;->RED:Lfix/Color;
    }
.end subannotation
.field public static final aFieldRef:Ljava/lang/reflect/Field; = Lfix/Values;->anInt:I
.field public static final aMethodRef:Ljava/lang/reflect/Method; = Lfix/Ops;->helper(ILjava/lang/String;)I
.field public static final aMethodType:Ljava/lang/invoke/MethodType; = (ILjava/lang/String;)V
.field public static final aMethodHandle:Ljava/lang/invoke/MethodHandle; = invoke-static@Lfix/Ops;->helper(ILjava/lang/String;)I
.field public static final aGetHandle:Ljava/lang/invoke/MethodHandle; = static-get@Lfix/Values;->anInt:I
