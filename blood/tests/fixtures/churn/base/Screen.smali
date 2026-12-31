.class public Lcom/x/Screen;
.super Ljava/lang/Object;
.method public static draw()V
    .registers 3
    const/4 v0, 0x2
    const-string v1, "text"
    new-instance v2, Ljava/lang/Object;
    invoke-direct {v2}, Ljava/lang/Object;-><init>()V
    invoke-static {v0, v1, v2}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
    invoke-static {}, Lcom/x/c;->c()V
    return-void
.end method
.method public static wide(IJLjava/lang/String;Ljava/lang/Object;)V
    .registers 5
    invoke-static {p0, p1, p2, p3, p4}, Lcom/x/a;->b(IJLjava/lang/String;Ljava/lang/Object;)J
    return-void
.end method
