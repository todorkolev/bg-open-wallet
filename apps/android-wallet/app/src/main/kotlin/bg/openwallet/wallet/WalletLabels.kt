package bg.openwallet.wallet

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import bg.openwallet.androidwallet.*
import bg.openwallet.wallet.gateway.CredentialKind
import bg.openwallet.wallet.gateway.DisclosureIssue
import bg.openwallet.wallet.gateway.FullIssue
import bg.openwallet.wallet.gateway.FullIssuer
import bg.openwallet.wallet.net.LiveIssue

internal sealed interface FullFlowProblem {
    data class Operation(val reason: FullIssue) : FullFlowProblem
    data class Catalogue(val reason: CatalogueAdmissionReason) : FullFlowProblem
    data class Migration(val reason: MigrationReason) : FullFlowProblem
    data class Connection(val reason: LiveIssue) : FullFlowProblem
}

@StringRes
internal fun FullFlowProblem.title(): Int = when (this) {
    is FullFlowProblem.Operation -> when (reason) {
        FullIssue.MISSING_FACTOR -> R.string.error_device_auth_title
        FullIssue.REQUEST_EXPIRED -> R.string.refusal_expired_title
        FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED,
        FullIssue.PEER_UNTRUSTED, FullIssue.PEER_REVOKED, FullIssue.PEER_REPLAY, FullIssue.PEER_QUOTA_EXCEEDED,
        FullIssue.PREDICATE_REPLAY, FullIssue.INVALID_REQUEST_SIGNATURE, FullIssue.ALTERED_PAYMENT,
        FullIssue.DUPLICATE_JTI, FullIssue.KEY_CLONING_FORBIDDEN -> R.string.refusal_title
        else -> R.string.error_action_unavailable
    }
    is FullFlowProblem.Catalogue -> when (reason) {
        CatalogueAdmissionReason.INVALID_SIGNATURE, CatalogueAdmissionReason.DIGEST_MISMATCH,
        CatalogueAdmissionReason.ROLLBACK, CatalogueAdmissionReason.CONFLICT,
        CatalogueAdmissionReason.PROOF_BLOCKED -> R.string.refusal_title
        else -> R.string.error_action_unavailable
    }
    is FullFlowProblem.Migration -> when (reason) {
        MigrationReason.UNAUTHORIZED_ISSUER, MigrationReason.INVALID_SIGNATURE,
        MigrationReason.OWNER_LOCK_MISMATCH -> R.string.refusal_title
        MigrationReason.ISSUER_UNAVAILABLE, MigrationReason.STATUS_UNAVAILABLE -> R.string.error_connection_title
        else -> R.string.error_action_unavailable
    }
    is FullFlowProblem.Connection -> when (reason) {
        LiveIssue.FLOW_UNAVAILABLE -> R.string.error_action_unavailable
        else -> R.string.error_connection_title
    }
}

@StringRes
internal fun FullFlowProblem.label(): Int = when (this) {
    is FullFlowProblem.Operation -> reason.label()
    is FullFlowProblem.Catalogue -> reason.label()
    is FullFlowProblem.Migration -> reason.label()
    is FullFlowProblem.Connection -> reason.label()
}

@StringRes
internal fun FullIssue.label(): Int = when (this) {
    FullIssue.ACTIVATION_REQUIRED -> R.string.full_activation_required
    FullIssue.CROSS_BORDER_ISSUANCE_BLOCKED -> R.string.full_foreign_blocked
    FullIssue.PEER_UNTRUSTED, FullIssue.PEER_REVOKED -> R.string.full_peer_refused
    FullIssue.PEER_QUOTA_EXCEEDED -> R.string.full_peer_quota
    FullIssue.AGE_REQUIRED -> R.string.full_age_required
    FullIssue.PREDICATE_UNAVAILABLE -> R.string.full_predicate_unavailable
    FullIssue.PREDICATE_PROOF_FAILED -> R.string.full_predicate_failed
    FullIssue.PREDICATE_REISSUE_REQUIRED -> R.string.full_predicate_reissue
    FullIssue.PREDICATE_REPLAY, FullIssue.PEER_REPLAY, FullIssue.DUPLICATE_JTI -> R.string.full_already_used
    FullIssue.INVALID_REQUEST_SIGNATURE -> R.string.full_bad_signature
    FullIssue.ALTERED_PAYMENT -> R.string.full_altered_payment
    FullIssue.MISSING_FACTOR -> R.string.full_factors_failed
    FullIssue.PSP_STATUS_UNAVAILABLE -> R.string.full_psp_unavailable
    FullIssue.MAX_UNITS_EXCEEDED -> R.string.full_units_limit
    FullIssue.KEY_CLONING_FORBIDDEN -> R.string.full_key_cloning
    FullIssue.RECOVERY_REQUIRED -> R.string.full_recovery_required
    FullIssue.MIGRATION_UNSUPPORTED, FullIssue.MIGRATION_UNREADABLE, FullIssue.MIGRATION_TOO_LARGE -> R.string.full_migration_invalid
    FullIssue.REQUEST_EXPIRED -> R.string.refusal_expired
    FullIssue.REAUTH_REQUIRED -> R.string.full_migration_reauth
    FullIssue.INVALID_ENGAGEMENT -> R.string.full_invalid_engagement
    FullIssue.INVALID_ISSUANCE_MODE -> R.string.full_invalid_issuance_mode
    FullIssue.INVALID_PAYMENT_REQUEST -> R.string.full_invalid_payment
    FullIssue.UNSIGNED_CONFIRMATION_REQUIRED -> R.string.full_unsigned_confirmation
}

@StringRes internal fun CatalogueAdmissionReason.label(): Int = when (this) {
    CatalogueAdmissionReason.INVALID_SIGNATURE, CatalogueAdmissionReason.DIGEST_MISMATCH -> R.string.catalogue_integrity_refused
    CatalogueAdmissionReason.EXPIRED, CatalogueAdmissionReason.NOT_YET_EFFECTIVE -> R.string.catalogue_time_refused
    CatalogueAdmissionReason.ROLLBACK, CatalogueAdmissionReason.CONFLICT -> R.string.catalogue_sequence_refused
    CatalogueAdmissionReason.MISSING, CatalogueAdmissionReason.MALFORMED, CatalogueAdmissionReason.UNKNOWN,
    CatalogueAdmissionReason.WITHDRAWN, CatalogueAdmissionReason.STORE_UNAVAILABLE,
    CatalogueAdmissionReason.PROOF_BLOCKED -> R.string.catalogue_unavailable
}

@StringRes internal fun LiveIssue.label(): Int = when (this) {
    LiveIssue.INVALID_CONFIGURATION -> R.string.connection_invalid
    LiveIssue.UNREACHABLE -> R.string.connection_unreachable
    LiveIssue.TLS_REJECTED -> R.string.connection_tls_rejected
    LiveIssue.SERVICE_UNAVAILABLE -> R.string.connection_service_unavailable
    LiveIssue.TRUST_REQUIRED -> R.string.connection_trust_required
    LiveIssue.AUTHORIZATION_REQUIRED -> R.string.connection_authorization_required
    LiveIssue.INSUFFICIENT_KEY_ASSURANCE -> R.string.connection_insufficient_key_assurance
    LiveIssue.MISSING_MOBILE_NONCE_ENDPOINT -> R.string.connection_missing_mobile_nonce_endpoint
    LiveIssue.PREDICATE_NOT_SATISFIED -> R.string.poa_predicate_not_satisfied
    LiveIssue.FLOW_UNAVAILABLE -> R.string.connection_flow_unavailable
    LiveIssue.REQUEST_REFUSED, LiveIssue.MALFORMED_RESPONSE -> R.string.connection_service_refused
}

@StringRes
internal fun MigrationReason.label(): Int = when (this) {
    MigrationReason.OWNER_LOCK_MISMATCH -> R.string.migration_digest_mismatch
    MigrationReason.AUTHENTICATION_FAILED -> R.string.migration_password_incorrect
    MigrationReason.STORAGE_FAILURE -> R.string.vault_failed
    MigrationReason.REISSUANCE_REQUIRED -> R.string.migration_pending_reissue
    MigrationReason.CANCELLED -> R.string.migration_cancelled
    MigrationReason.EXPIRED_CREDENTIAL -> R.string.migration_credential_expired
    MigrationReason.ISSUER_UNAVAILABLE, MigrationReason.STATUS_UNAVAILABLE -> R.string.connection_service_unavailable
    MigrationReason.UNAUTHORIZED_ISSUER -> R.string.refusal_untrusted
    MigrationReason.INVALID_SIGNATURE -> R.string.full_bad_signature
    MigrationReason.STATUS_INVALID -> R.string.migration_credential_invalid
    MigrationReason.REISSUANCE_FAILED -> R.string.migration_reissue_failed
    MigrationReason.PARTIAL_IMPORT -> R.string.migration_partial
    MigrationReason.UNSUPPORTED_PROFILE, MigrationReason.MALFORMED,
    MigrationReason.CONFLICT, MigrationReason.INVALID_SCHEMA -> R.string.full_migration_invalid
}

@StringRes
internal fun TypedValidationResult.label(): Int = when (this) {
    TypedValidationResult.VALID -> R.string.validation_valid
    TypedValidationResult.INVALID -> R.string.validation_invalid
    TypedValidationResult.INDETERMINATE -> R.string.validation_indeterminate
    TypedValidationResult.INVALID_REVOKED -> R.string.validation_revoked
}

@StringRes
internal fun OpenId4VpRejection.label(): Int = when (this) {
    OpenId4VpRejection.RESPONSE_ENCRYPTION_DOWNGRADE, OpenId4VpRejection.UNSUPPORTED_RESPONSE_ALGORITHM,
    OpenId4VpRejection.UNSUPPORTED_RESPONSE_CURVE -> R.string.refusal_downgrade
    OpenId4VpRejection.X5C_ABSENT, OpenId4VpRejection.X5C_CHAIN_INVALID, OpenId4VpRejection.X5C_ROOT_INCLUDED,
    OpenId4VpRejection.LEAF_DER_BINDING_MISMATCH, OpenId4VpRejection.LEAF_SPKI_BINDING_MISMATCH,
    OpenId4VpRejection.CERTIFICATE_POLICY_MISMATCH, OpenId4VpRejection.CLIENT_ID_DIGEST_MISMATCH -> R.string.refusal_untrusted
    OpenId4VpRejection.CERTIFICATE_STALE, OpenId4VpRejection.CERTIFICATE_REVOKED -> R.string.refusal_certificate_status
    OpenId4VpRejection.REQUEST_OBJECT_EXPIRED -> R.string.refusal_expired
    OpenId4VpRejection.JAR_UNSIGNED, OpenId4VpRejection.JAR_SIGNATURE_INVALID,
    OpenId4VpRejection.PROJECTION_SIGNATURE_INVALID -> R.string.full_bad_signature
    OpenId4VpRejection.DCQL_NOT_SATISFIED -> R.string.refusal_claims
    OpenId4VpRejection.JAR_ABSENT, OpenId4VpRejection.JAR_UNPARSEABLE, OpenId4VpRejection.KID_PROHIBITED,
    OpenId4VpRejection.REQUEST_URI_MISMATCH, OpenId4VpRejection.REQUEST_PROFILE_MISMATCH,
    OpenId4VpRejection.IAT_MISSING, OpenId4VpRejection.EXP_MISSING, OpenId4VpRejection.EXP_NOT_IAT_PLUS_300,
    OpenId4VpRejection.IAT_IN_FUTURE -> R.string.refusal_core
}

@StringRes
internal fun HandoffTransportState.label(): Int = when (this) {
    HandoffTransportState.QUEUED -> R.string.rights_queued
    HandoffTransportState.HANDED_OFF -> R.string.rights_hand_off
    HandoffTransportState.RECEIVED -> R.string.rights_received
    HandoffTransportState.FAILED_RETRYABLE -> R.string.rights_retryable
    HandoffTransportState.FAILED_FINAL -> R.string.rights_failed
    HandoffTransportState.EXPIRED -> R.string.rights_expired
    HandoffTransportState.DELETED -> R.string.rights_deleted
}

@StringRes
internal fun RightsRequestDisposition.label(): Int = when (this) {
    RightsRequestDisposition.HAND_OFF -> R.string.rights_hand_off
    RightsRequestDisposition.ACCEPTED -> R.string.rights_accepted
    RightsRequestDisposition.PARTIAL -> R.string.rights_partial
    RightsRequestDisposition.RETAINED -> R.string.rights_retained
    RightsRequestDisposition.PROCESSOR_PENDING -> R.string.rights_processor_pending
    RightsRequestDisposition.COMPLETED -> R.string.history_completed
}

@StringRes
internal fun FullIssuer.localizedLabel(): Int = fixtureLabel() ?: R.string.catalogue_live_issuer

@StringRes
internal fun DisclosureIssue.label(): Int = when (this) {
    DisclosureIssue.OUTSIDE_REGISTRATION -> R.string.refusal_outside
    DisclosureIssue.RETENTION_MISMATCH -> R.string.refusal_retention
    DisclosureIssue.EXPIRED -> R.string.refusal_expired
    DisclosureIssue.DENIED -> R.string.refusal_denied
    DisclosureIssue.INTERMEDIARY_UNVERIFIED -> R.string.full_unverified_intermediary
    DisclosureIssue.PID_REQUIRED -> R.string.refusal_pid
    DisclosureIssue.MDL_REQUIRED -> R.string.refusal_mdl
    DisclosureIssue.EHIC_REQUIRED -> R.string.refusal_ehic
    DisclosureIssue.CORE_REFUSAL -> R.string.refusal_core
}

@StringRes
internal fun nonCompletionReasonLabel(reason: String): Int? = when (reason) {
    "user_denied" -> R.string.refusal_denied
    else -> FullIssue.entries.firstOrNull { it.name == reason }?.label()
        ?: DisclosureIssue.entries.firstOrNull { it.name == reason }?.label()
        ?: MigrationReason.entries.firstOrNull { it.name == reason }?.label()
}

@Composable
internal fun credentialTypeName(type: String?): String = stringResource(when (type) {
    "urn:eudi:pid:1", "eu.europa.ec.eudi.pid.1" -> CredentialKind.PID.title()
    "org.iso.18013.5.1.mDL" -> CredentialKind.MDL.title()
    "urn:eudi:ehic:1" -> CredentialKind.EHIC.title()
    DisclosureMinimizer.AGE_DOCUMENT_TYPE -> CredentialKind.AGE.title()
    else -> fixtureCredentialTypeLabel(type) ?: R.string.migration_unknown_type
})
