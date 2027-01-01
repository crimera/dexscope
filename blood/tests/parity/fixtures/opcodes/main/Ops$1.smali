.class synthetic Lfix/Ops$1;
.super Ljava/lang/Object;
.source "Ops.java"

.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lfix/Ops;
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x1008
    name = null
.end annotation

.field static final synthetic $SwitchMap$fix$Color:[I
.field static final synthetic $SwitchMap$fix$Color2:[I

.method static constructor <clinit>()V
    .registers 4

    invoke-static {}, Lfix/Color;->values()[Lfix/Color;
    move-result-object v0
    array-length v0, v0
    new-array v0, v0, [I
    sput-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color:[I

    :try_start_a
    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color:[I
    sget-object v1, Lfix/Color;->RED:Lfix/Color;
    invoke-virtual {v1}, Lfix/Color;->ordinal()I
    move-result v1
    const/4 v2, 0x1
    aput v2, v0, v1
    :try_end_14
    .catch Ljava/lang/NoSuchFieldError; {:try_start_a .. :try_end_14} :catch_15

    :catch_15
    :try_start_15
    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color:[I
    sget-object v1, Lfix/Color;->GREEN:Lfix/Color;
    invoke-virtual {v1}, Lfix/Color;->ordinal()I
    move-result v1
    const/4 v2, 0x2
    aput v2, v0, v1
    :try_end_1f
    .catch Ljava/lang/NoSuchFieldError; {:try_start_15 .. :try_end_1f} :catch_20

    :catch_20
    :try_start_20
    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color:[I
    sget-object v1, Lfix/Color;->BLUE:Lfix/Color;
    invoke-virtual {v1}, Lfix/Color;->ordinal()I
    move-result v1
    const/4 v2, 0x3
    aput v2, v0, v1
    :try_end_2a
    .catch Ljava/lang/NoSuchFieldError; {:try_start_20 .. :try_end_2a} :catch_2b

    :catch_2b
    invoke-static {}, Lfix/Color;->values()[Lfix/Color;
    move-result-object v0
    array-length v0, v0
    new-array v0, v0, [I
    sput-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color2:[I

    :try_start_35
    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color2:[I
    sget-object v1, Lfix/Color;->RED:Lfix/Color;
    invoke-virtual {v1}, Lfix/Color;->ordinal()I
    move-result v1
    const/16 v2, 0x64
    aput v2, v0, v1
    :try_end_3f
    .catch Ljava/lang/NoSuchFieldError; {:try_start_35 .. :try_end_3f} :catch_40

    :catch_40
    :try_start_40
    sget-object v0, Lfix/Ops$1;->$SwitchMap$fix$Color2:[I
    sget-object v1, Lfix/Color;->BLUE:Lfix/Color;
    invoke-virtual {v1}, Lfix/Color;->ordinal()I
    move-result v1
    const/16 v2, 0x3e8
    aput v2, v0, v1
    :try_end_4a
    .catch Ljava/lang/NoSuchFieldError; {:try_start_40 .. :try_end_4a} :catch_4b

    :catch_4b
    return-void
.end method
