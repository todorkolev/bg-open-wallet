# Preserve deployed component names for binary inspection. R8 can still remove unused core code.
-keepnames class bg.openwallet.**
# The live transport exposes the native prover and physical key bridge to authenticated flows.
-keep,allowoptimization class bg.openwallet.synthetic.wallet.AndroidKeystorePhysicalBridge { *; }
-keep,allowoptimization class bg.openwallet.synthetic.wallet.zkp.LongfellowAndroidProver { *; }
# Preserve the audit point for production gateway construction.
-keep,allowoptimization class bg.openwallet.synthetic.wallet.WalletGatewayFactory { *; }
-keep,allowoptimization class bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway
-keep,allowoptimization class bg.openwallet.synthetic.wallet.storage.EncryptedWalletStorage
-keepclassmembers class bg.openwallet.synthetic.wallet.net.LiveSyntheticHttpGateway {
    bg.openwallet.androidwallet.PhysicalAndroidKeyBridge signingKeys;
    bg.openwallet.synthetic.wallet.zkp.AgePredicateProver ageProver;
}
