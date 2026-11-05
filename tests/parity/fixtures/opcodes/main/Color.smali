.class public final enum Lfix/Color;
.super Ljava/lang/Enum;
.source "Color.java"

.annotation system Ldalvik/annotation/Signature;
    value = {
        "Ljava/lang/Enum<",
        "Lfix/Color;",
        ">;"
    }
.end annotation

.field public static final enum BLUE:Lfix/Color;
.field public static final enum GREEN:Lfix/Color;
.field public static final enum RED:Lfix/Color;
.field private static final synthetic $VALUES:[Lfix/Color;

.method static constructor <clinit>()V
    .registers 5

    new-instance v0, Lfix/Color;
    const-string v1, "RED"
    const/4 v2, 0x0
    invoke-direct {v0, v1, v2}, Lfix/Color;-><init>(Ljava/lang/String;I)V
    sput-object v0, Lfix/Color;->RED:Lfix/Color;

    new-instance v0, Lfix/Color;
    const-string v1, "GREEN"
    const/4 v3, 0x1
    invoke-direct {v0, v1, v3}, Lfix/Color;-><init>(Ljava/lang/String;I)V
    sput-object v0, Lfix/Color;->GREEN:Lfix/Color;

    new-instance v0, Lfix/Color;
    const-string v1, "BLUE"
    const/4 v4, 0x2
    invoke-direct {v0, v1, v4}, Lfix/Color;-><init>(Ljava/lang/String;I)V
    sput-object v0, Lfix/Color;->BLUE:Lfix/Color;

    invoke-static {}, Lfix/Color;->$values()[Lfix/Color;
    move-result-object v0
    sput-object v0, Lfix/Color;->$VALUES:[Lfix/Color;
    return-void
.end method

.method private static synthetic $values()[Lfix/Color;
    .registers 3

    const/4 v0, 0x3
    new-array v0, v0, [Lfix/Color;
    const/4 v1, 0x0
    sget-object v2, Lfix/Color;->RED:Lfix/Color;
    aput-object v2, v0, v1
    const/4 v1, 0x1
    sget-object v2, Lfix/Color;->GREEN:Lfix/Color;
    aput-object v2, v0, v1
    const/4 v1, 0x2
    sget-object v2, Lfix/Color;->BLUE:Lfix/Color;
    aput-object v2, v0, v1
    return-object v0
.end method

.method private constructor <init>(Ljava/lang/String;I)V
    .registers 3

    invoke-direct {p0, p1, p2}, Ljava/lang/Enum;-><init>(Ljava/lang/String;I)V
    return-void
.end method

.method public static valueOf(Ljava/lang/String;)Lfix/Color;
    .registers 2

    const-class v0, Lfix/Color;
    invoke-static {v0, p0}, Ljava/lang/Enum;->valueOf(Ljava/lang/Class;Ljava/lang/String;)Ljava/lang/Enum;
    move-result-object p0
    check-cast p0, Lfix/Color;
    return-object p0
.end method

.method public static values()[Lfix/Color;
    .registers 1

    sget-object v0, Lfix/Color;->$VALUES:[Lfix/Color;
    invoke-virtual {v0}, [Lfix/Color;->clone()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, [Lfix/Color;
    return-object v0
.end method
