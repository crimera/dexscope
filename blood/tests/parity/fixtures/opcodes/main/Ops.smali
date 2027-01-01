.class public Lfix/Ops;
.super Ljava/lang/Object;
.source "Ops.java"

.method public constructor <init>()V
    .registers 1
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

# javac-style switch over $SwitchMap (packed-switch)
.method public static packed(Lfix/Color;)I
    .registers 3

    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color:[I
    invoke-virtual {p0}, Lfix/Color;->ordinal()I
    move-result v1
    aget v0, v0, v1
    packed-switch v0, :pswitch_data_16

    const/4 v0, -0x1
    return v0

    :pswitch_10
    const/16 v0, 0xa
    return v0

    :pswitch_13
    const/16 v0, 0x14
    return v0

    :pswitch_16
    const/16 v0, 0x1e
    return v0

    :pswitch_data_16
    .packed-switch 0x1
        :pswitch_10
        :pswitch_13
        :pswitch_16
    .end packed-switch
.end method

# sparse-switch over a second switch map whose values are 100 and 1000
.method public static sparse(Lfix/Color;)Ljava/lang/String;
    .registers 3

    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color2:[I
    invoke-virtual {p0}, Lfix/Color;->ordinal()I
    move-result v1
    aget v0, v0, v1
    sparse-switch v0, :sswitch_data_1e

    const-string v0, "other"
    return-object v0

    :sswitch_10
    const-string v0, "red"
    return-object v0

    :sswitch_14
    const-string v0, "blue"
    return-object v0

    :sswitch_data_1e
    .sparse-switch
        0x64 -> :sswitch_10
        0x3e8 -> :sswitch_14
    .end sparse-switch
.end method

# switch directly on ordinal() (no switch map)
.method public static direct(Lfix/Color;)I
    .registers 2

    invoke-virtual {p0}, Lfix/Color;->ordinal()I
    move-result v0
    packed-switch v0, :pswitch_data_10

    const/4 v0, 0x0
    return v0

    :pswitch_a
    const/4 v0, 0x1
    return v0

    :pswitch_d
    const/4 v0, 0x2
    return v0

    :pswitch_data_10
    .packed-switch 0x0
        :pswitch_a
        :pswitch_d
    .end packed-switch
.end method

.method public static helper(ILjava/lang/String;)I
    .registers 4
    invoke-static {p1}, Ljava/lang/String;->valueOf(Ljava/lang/Object;)Ljava/lang/String;
    move-result-object v0
    add-int/lit8 v1, p0, 0x5
    return v1
.end method

.method public static caller()I
    .registers 3
    const/16 v0, 0x2a
    const-string v1, "arg"
    invoke-static {v0, v1}, Lfix/Ops;->helper(ILjava/lang/String;)I
    move-result v0
    return v0
.end method

# ODEX-only opcode that dexlib2 still decodes
.method public static bad()V
    .registers 1
    throw-verification-error generic-error, Lfix/Ops;
.end method
