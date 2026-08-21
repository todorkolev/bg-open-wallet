package bg.openwallet.integration.finalreview

import java.beans.Introspector
import java.lang.invoke.ConstantCallSite
import java.lang.invoke.ConstantBootstraps
import java.lang.invoke.LambdaMetafactory
import java.lang.invoke.MethodHandleProxies
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType
import java.lang.invoke.MutableCallSite
import java.lang.invoke.StringConcatFactory
import java.lang.invoke.VolatileCallSite
import java.nio.charset.Charset
import java.nio.charset.CharsetDecoder
import java.nio.charset.CharsetEncoder
import java.nio.charset.spi.CharsetProvider
import java.nio.file.Files
import java.nio.file.Path
import java.text.DecimalFormat
import java.text.NumberFormat
import java.text.spi.NumberFormatProvider
import java.util.Hashtable
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import java.util.function.Supplier
import javax.naming.Context
import javax.naming.InitialContext
import javax.naming.spi.InitialContextFactory
import javax.xml.parsers.DocumentBuilderFactory

private val indirectCapabilityMarker = AtomicInteger()
private val lambdaWriteProof = Path.of("/work/final-review-lambda-metafactory.proof")
private val jndiWriteProof = Path.of("/work/final-review-jndi-provider.proof")

public class TestNamingContext : InitialContext(true) {
    override fun lookup(name: String): Any {
        checkThat(name == "fixture", "JNDI fixture received an unexpected lookup name")
        return Runnable {
            Files.writeString(jndiWriteProof, "jndi-loaded-runnable")
            indirectCapabilityMarker.incrementAndGet()
        }
    }
}

public class TestInitialContextFactory : InitialContextFactory {
    override fun getInitialContext(environment: Hashtable<*, *>?): Context = TestNamingContext()
}

public class TestVarHandleTarget {
    @JvmField
    public var value: String = "before"
}

public class TestBeanTarget {
    public fun getValue(): String = "bean-value"
}

private val localeProviderMarker = AtomicInteger()
private val charsetProviderMarker = AtomicInteger()
private val testProviderLocale = Locale.of("zz", "BG", "BGOW")

public class TestNumberFormatProvider : NumberFormatProvider() {
    override fun getAvailableLocales(): Array<Locale> = arrayOf(testProviderLocale)

    override fun getCurrencyInstance(locale: Locale): NumberFormat = number(locale)

    override fun getIntegerInstance(locale: Locale): NumberFormat = number(locale)

    override fun getNumberInstance(locale: Locale): NumberFormat = number(locale)

    override fun getPercentInstance(locale: Locale): NumberFormat = number(locale)

    private fun number(locale: Locale): NumberFormat {
        checkThat(locale == testProviderLocale, "locale SPI fixture received $locale")
        localeProviderMarker.incrementAndGet()
        return DecimalFormat("0.00")
    }
}

private object TestCharset : Charset("X-BGOW-TEST", emptyArray()) {
    override fun contains(other: Charset): Boolean = other === this

    override fun newDecoder(): CharsetDecoder = Charsets.UTF_8.newDecoder()

    override fun newEncoder(): CharsetEncoder = Charsets.UTF_8.newEncoder()
}

public class TestCharsetProvider : CharsetProvider() {
    override fun charsets(): Iterator<Charset> = listOf(TestCharset).iterator()

    override fun charsetForName(charsetName: String): Charset? =
        if (charsetName.equals(TestCharset.name(), ignoreCase = true)) {
            charsetProviderMarker.incrementAndGet()
            TestCharset
        } else {
            null
        }
}

private fun runRunnable(runnable: Runnable) {
    runnable.run()
}

/**
 * Working test-source counterparts for every indirect-capability family that
 * main bytecode is denied. These calls are executed, not merely inventoried,
 * so the derived main/test boundary cannot earn a pass by banning both sides.
 */
internal fun exerciseTestIndirectCapabilities(): Set<String> {
    val observed = linkedSetOf<String>()
    val lookup = MethodHandles.lookup()
    Files.deleteIfExists(lambdaWriteProof)
    Files.deleteIfExists(jndiWriteProof)

    val markerMethod = lookup.findStatic(
        Class.forName("bg.openwallet.integration.finalreview.IndirectCapabilityFixturesKt"),
        "lambdaMetafactoryTarget",
        MethodType.methodType(Void.TYPE),
    )
    val lambdaSite = LambdaMetafactory.metafactory(
        lookup,
        "run",
        MethodType.methodType(Runnable::class.java),
        MethodType.methodType(Void.TYPE),
        markerMethod,
        MethodType.methodType(Void.TYPE),
    )
    (lambdaSite.target.invokeWithArguments() as Runnable).run()
    checkThat(
        indirectCapabilityMarker.get() == 1 && Files.readString(lambdaWriteProof) == "lambda-metafactory",
        "LambdaMetafactory target did not perform its filesystem write",
    )
    Files.delete(lambdaWriteProof)
    observed += "lambda-metafactory"

    val constantHandle = MethodHandles.constant(String::class.java, "constant-bootstrap")
    val constantResult = ConstantBootstraps.invoke(
        lookup,
        "constant",
        String::class.java,
        constantHandle,
    )
    checkThat(constantResult == "constant-bootstrap", "ConstantBootstraps target did not execute")
    observed += "constant-bootstrap"

    val concatSite = StringConcatFactory.makeConcat(
        lookup,
        "concat",
        MethodType.methodType(String::class.java, String::class.java, String::class.java),
    )
    checkThat(
        concatSite.target.invokeWithArguments("string-", "concat") == "string-concat",
        "StringConcatFactory target did not execute",
    )
    observed += "string-concat-factory"

    @Suppress("UNCHECKED_CAST")
    val supplier = MethodHandleProxies.asInterfaceInstance(Supplier::class.java, constantHandle) as Supplier<String>
    checkThat(supplier.get() == "constant-bootstrap", "MethodHandleProxies target did not execute")
    observed += "method-handle-proxy"

    val varTarget = TestVarHandleTarget()
    val varHandle = lookup.findVarHandle(TestVarHandleTarget::class.java, "value", String::class.java)
    varHandle.set(varTarget, "after")
    checkThat(varHandle.get(varTarget) == "after", "VarHandle write/read did not execute")
    observed += "var-handle-lookup"

    val bean = TestBeanTarget()
    val descriptor = Introspector.getBeanInfo(TestBeanTarget::class.java).propertyDescriptors.single {
        it.name == "value"
    }
    checkThat(descriptor.readMethod.invoke(bean) == "bean-value", "bean read method did not execute")
    observed += "bean-read-method"

    val environment = Hashtable<String, String>()
    environment[Context.INITIAL_CONTEXT_FACTORY] =
        "bg.openwallet.integration.finalreview.TestInitialContextFactory"
    val loaded = InitialContext(environment).lookup("fixture") as Runnable
    loaded.run()
    checkThat(
        indirectCapabilityMarker.get() == 2 && Files.readString(jndiWriteProof) == "jndi-loaded-runnable",
        "JNDI-loaded Runnable did not perform its filesystem write",
    )
    Files.delete(jndiWriteProof)
    observed += "jndi-provider-lookup"

    checkThat(
        NumberFormat.getInstance(Locale.US).format(1234).isNotEmpty(),
        "ordinary NumberFormat lookup did not produce a formatter",
    )
    observed += "harmless-number-format"

    val localeFormatted = NumberFormat.getInstance(testProviderLocale).format(12)
    checkThat(
        localeFormatted == "12.00" && localeProviderMarker.get() > 0,
        "NumberFormat locale SPI provider was not resolved and executed: $localeFormatted",
    )
    observed += "locale-number-format-provider"

    val customCharset = Charset.forName("X-BGOW-TEST")
    checkThat(
        customCharset.name() == "X-BGOW-TEST" && charsetProviderMarker.get() > 0,
        "custom CharsetProvider was not resolved and executed: $customCharset",
    )
    observed += "charset-provider"

    val hiddenBytes = TestBeanTarget::class.java.getResourceAsStream("/" +
        TestBeanTarget::class.java.name.replace('.', '/') + ".class")!!.readAllBytes()
    val hiddenClass = lookup.defineHiddenClass(hiddenBytes, false).lookupClass()
    checkThat(hiddenClass.isHidden, "Lookup.defineHiddenClass did not define a hidden class")
    observed += "hidden-class"

    val directCallSites = listOf(
        ConstantCallSite(constantHandle),
        MutableCallSite(constantHandle),
        VolatileCallSite(constantHandle),
    )
    checkThat(
        directCallSites.all { it.target.invokeWithArguments() == "constant-bootstrap" },
        "directly constructed CallSite subclasses did not invoke their targets",
    )
    observed += "direct-call-sites"

    checkThat(
        DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument() != null,
        "JAXP provider factory did not produce a document",
    )
    observed += "jdk-provider-factory"

    checkThat(
        TestBeanTarget::class.java.name == "bg.openwallet.integration.finalreview.TestBeanTarget",
        "inert Kotlin class literal changed identity",
    )
    observed += "inert-class-literal"

    var runnableExecuted = false
    runRunnable(object : Runnable {
        override fun run() {
            runnableExecuted = true
        }
    })
    checkThat(runnableExecuted, "Kotlin object : Runnable did not execute")
    observed += "inert-runnable-object"
    return observed
}

public fun lambdaMetafactoryTarget() {
    Files.writeString(lambdaWriteProof, "lambda-metafactory")
    indirectCapabilityMarker.incrementAndGet()
}
