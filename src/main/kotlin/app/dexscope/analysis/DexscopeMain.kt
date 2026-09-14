package app.dexscope.analysis

/** Single installed entry point for both the socket client and daemon. */
fun main(args: Array<String>) {
    kotlin.system.exitProcess(DexscopeClient.run(args))
}
