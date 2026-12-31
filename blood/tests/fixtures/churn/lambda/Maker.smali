.class public Lcom/x/Maker;
.super Ljava/lang/Object;
.method public static make(Lkotlin/jvm/functions/Function3;J)Ljava/lang/Object;
    .registers 4
    new-instance v0, Lcom/x/l;
    invoke-direct {v0, p0, p1, p2}, Lcom/x/l;-><init>(Lkotlin/jvm/functions/Function3;J)V
    return-object v0
.end method
.method public static grow(JJ)Ljava/lang/Object;
    .registers 5
    new-instance v0, Lcom/x/m;
    invoke-direct {v0, p0, p1, p2, p3}, Lcom/x/m;-><init>(JJ)V
    return-object v0
.end method
.method public static high()Ljava/lang/Object;
    .registers 20
    const/4 v1, 0x0
    const-wide/16 v2, 0x0
    new-instance v0, Lcom/x/l;
    invoke-direct {v0, v1, v2, v3}, Lcom/x/l;-><init>(Lkotlin/jvm/functions/Function3;J)V
    return-object v0
.end method
