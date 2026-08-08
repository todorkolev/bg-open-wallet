package bg.openwallet.build

fun main() {
    check(WritableProjectRootProof.value() == "second-gradle-module")
    println("writable-project-root-proof=passed")
}
