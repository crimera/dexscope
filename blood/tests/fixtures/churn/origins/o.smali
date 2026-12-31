.class public Lcom/x/o;
.super Ljava/lang/Object;
.method public static f(ILjava/lang/String;Ljava/lang/Object;)Ljava/lang/String;
    .registers 3
    return-object p1
.end method
.method public static run(Lcom/x/b;)Ljava/lang/String;
    .registers 5
    iget-object v0, p0, Lcom/x/b;->a:Ljava/lang/String;
    const-string v1, "label"
    const/4 v2, 0x3
    invoke-static {v2, v0, p0}, Lcom/x/o;->f(ILjava/lang/String;Ljava/lang/Object;)Ljava/lang/String;
    move-result-object v3
    return-object v3
.end method
