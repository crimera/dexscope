.class public Lcom/x/b;
.super Ljava/lang/Object;
.implements Ljava/lang/Runnable;
.field public final a:Ljava/lang/String;
.field public final b:J
.method public constructor <init>(Ljava/lang/String;J)V
    .registers 4
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    iput-object p1, p0, Lcom/x/b;->a:Ljava/lang/String;
    iput-wide p2, p0, Lcom/x/b;->b:J
    return-void
.end method
.method public run()V
    .registers 3
    const/4 v0, 0x1
    iget-object v1, p0, Lcom/x/b;->a:Ljava/lang/String;
    invoke-static {v0, v1, p0}, Lcom/x/a;->a(ILjava/lang/String;Ljava/lang/Object;)V
    return-void
.end method
