package bg.openwallet.validationservice

fun mapValidation(observation: ValidationObservation): ValidationOutcome = when (observation) {
    ValidationObservation.SUCCESS -> ValidationOutcome.VALID
    ValidationObservation.SYNTAX_INVALID,
    ValidationObservation.SIGNATURE_INVALID,
    ValidationObservation.CHAIN_INVALID,
    ValidationObservation.TIME_INVALID,
    ValidationObservation.STATUS_INVALID,
    ValidationObservation.BINDING_INVALID,
    ValidationObservation.POLICY_INVALID,
    ValidationObservation.REVOKED,
    -> ValidationOutcome.INVALID
    ValidationObservation.TRUST_UNKNOWN,
    ValidationObservation.STATUS_UNKNOWN,
    ValidationObservation.TIME_UNCERTAIN,
    ValidationObservation.DEPENDENCY_FAILURE,
    ValidationObservation.STALE,
    ValidationObservation.WARNING,
    -> ValidationOutcome.INDETERMINATE
    ValidationObservation.UNSUPPORTED_FORMAT,
    ValidationObservation.UNSUPPORTED_PROFILE,
    ValidationObservation.UNSUPPORTED_CHANNEL,
    ValidationObservation.UNSUPPORTED_ZKP,
    ValidationObservation.UNSUPPORTED_REPRESENTATION,
    ValidationObservation.UNSUPPORTED_PAYMENT_SCA,
    ValidationObservation.UNSUPPORTED_QES,
    ValidationObservation.UNSUPPORTED_QSEAL,
    ValidationObservation.UNSUPPORTED_QUALIFIED_TIMESTAMP,
    ValidationObservation.UNSUPPORTED_PRESERVATION,
    -> ValidationOutcome.UNSUPPORTED
}

internal class Refusal(
    val dimension: FindingDimension,
    val code: FindingCode,
    val observation: ValidationObservation,
    detail: String,
) : RuntimeException(detail)

internal fun refuse(
    dimension: FindingDimension,
    code: FindingCode,
    observation: ValidationObservation,
    detail: String,
): Nothing = throw Refusal(dimension, code, observation, detail)

internal fun requireRule(
    condition: Boolean,
    dimension: FindingDimension,
    code: FindingCode,
    observation: ValidationObservation,
    detail: String,
) {
    if (!condition) refuse(dimension, code, observation, detail)
}
