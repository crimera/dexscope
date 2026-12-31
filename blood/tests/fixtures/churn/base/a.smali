.class public Lcom/x/a;
.super Ljava/lang/Object;
.field public static a:I
.field public static b:I
.method public static a(ILjava/lang/String;Ljava/lang/Object;)V
    .registers 5
    :start
    invoke-virtual {p1}, Ljava/lang/String;->length()I
    move-result v0
    sput v0, Lcom/x/a;->a:I
    invoke-virtual {p2}, Ljava/lang/Object;->hashCode()I
    :end
    .catch Ljava/lang/RuntimeException; {:start .. :end} :handler
    return-void
    :handler
    move-exception v1
    sput p0, Lcom/x/a;->b:I
    return-void
.end method
.method public static b(IJLjava/lang/String;Ljava/lang/Object;)J
    .registers 7
    long-to-int v0, p1
    add-int/2addr v0, p0
    invoke-static {v0, p3, p4}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
    return-wide p1
.end method
