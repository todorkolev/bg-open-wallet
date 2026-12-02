package bg.openwallet.infra.keys;

import java.util.Locale;
import java.util.Map;

/** Environment policy shared by PKCS#11 selection and the SPIFFE trust domain. */
final class BrokerEnvironment {
    private BrokerEnvironment() {}

    static boolean isProduction(Map<String, String> env) {
        String environment = env.get("BGOW_ENVIRONMENT");
        if (environment == null) return false; // Standalone synthetic broker defaults.
        return switch (environment.toLowerCase(Locale.ROOT)) {
            case "production", "prod" -> true;
            case "staging", "development", "synthetic", "test" -> false;
            default -> throw new SecurityException("Unknown BGOW_ENVIRONMENT: " + environment);
        };
    }
}
