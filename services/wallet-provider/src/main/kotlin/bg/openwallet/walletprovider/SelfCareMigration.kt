package bg.openwallet.walletprovider

/** This endpoint describes an on-device TS10 selection. It cannot export or import wallet data. */
internal fun migrationGuidance(request: JsonValue.Object): String {
    val scope = request.string("scope")
    val mode = request.string("transferMode")
    val selection = when (scope to mode) {
        "TRANSACTION_LOG" to "SELECTED_ENTRIES" -> "SELECT_LOG_ENTRIES_IN_SOURCE"
        "DEVICE_BOUND_CREDENTIAL" to "METADATA_FOR_REISSUANCE",
        "TRANSFERABLE_CREDENTIAL" to "METADATA_FOR_REISSUANCE" -> "SELECT_METADATA_FOR_ISSUER_REISSUANCE"
        "TRANSFERABLE_CREDENTIAL" to "FULL_TRANSFER" -> "SELECT_ELIGIBLE_CREDENTIAL_FOR_FULL_TRANSFER"
        else -> throw SelfCareRejected("MIGRATION_SCOPE_REJECTED")
    }
    val steps = listOf(
        selection, "EXPORT_ENCRYPTED_TS10_ON_SOURCE", "APPROVE_FRESH_UNIT_WITH_PASSKEY",
        "IMPORT_AND_CHECK_PER_ITEM_RESULTS_ON_DESTINATION",
    )
    return Json.objectOf(
        "profile" to Json.quote("synthetic-ts10-migration-v1"),
        "scope" to Json.quote(scope),
        "transferMode" to Json.quote(mode),
        "privateKeyTransfer" to "false",
        "steps" to steps.joinToString(",", "[", "]", transform = Json::quote),
    )
}
