.class public Lfix/Poly;
.super Ljava/lang/Object;
.source "Poly.java"

# NOTE: opcodes 0xfa-0xff. Native intentionally diverges from the JVM on these, so no parity case may touch this class.

.method public static poly(Ljava/lang/invoke/MethodHandle;I)I
    .registers 4
    invoke-polymorphic {p0, p1}, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (I)I
    move-result v0
    return v0
.end method

.method public static polyRange(Ljava/lang/invoke/MethodHandle;II)I
    .registers 5
    invoke-polymorphic/range {p0 .. p2}, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (II)I
    move-result v0
    return v0
.end method

.method public static custom(I)I
    .registers 2
    invoke-custom {p0}, call_site_0("run", (I)I, "arg", 0x1)@Lfix/Poly;->bootstrap(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;I)Ljava/lang/invoke/CallSite;
    move-result v0
    return v0
.end method

.method public static customRange(II)I
    .registers 4
    invoke-custom/range {p0 .. p1}, call_site_1("run2", (II)I)@Lfix/Poly;->bootstrap2(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;
    move-result v0
    return v0
.end method

.method public static handle()Ljava/lang/invoke/MethodHandle;
    .registers 1
    const-method-handle v0, invoke-static@Lfix/Ops;->helper(ILjava/lang/String;)I
    return-object v0
.end method

.method public static type()Ljava/lang/invoke/MethodType;
    .registers 1
    const-method-type v0, (ILjava/lang/String;)V
    return-object v0
.end method

.method public static bootstrap(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;I)Ljava/lang/invoke/CallSite;
    .registers 6
    const/4 v0, 0x0
    return-object v0
.end method

.method public static bootstrap2(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/CallSite;
    .registers 4
    const/4 v0, 0x0
    return-object v0
.end method
