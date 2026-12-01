import Foundation
import Testing
@testable import IOSWalletCore

@Test func bulgarianPersonalIdValidatesRealEGNsAcrossCenturiesAndLeapYears() throws {
    // 20th century (1990-05-14)
    let egn20 = try #require(BulgarianPersonalId.parse("9005146247"))
    #expect(egn20.kind == .egn)
    #expect(egn20.value == "9005146247")
    #expect(egn20.birthDate == BulgarianBirthDate(year: 1990, month: 5, day: 14))
    #expect(egn20.birthDate?.iso8601 == "1990-05-14")
    #expect(BulgarianPersonalId.isValidProductionId("9005146247"))

    // 19th century (1885-03-15, month + 20 = 23)
    let egn19 = try #require(BulgarianPersonalId.parse("8523150001"))
    #expect(egn19.kind == .egn)
    #expect(egn19.birthDate == BulgarianBirthDate(year: 1885, month: 3, day: 15))
    #expect(BulgarianPersonalId.isValidProductionId("8523150001"))

    // 21st century leap day (2000-02-29, month + 40 = 42)
    let egn21Leap = try #require(BulgarianPersonalId.parse("0042290000"))
    #expect(egn21Leap.kind == .egn)
    #expect(egn21Leap.birthDate == BulgarianBirthDate(year: 2000, month: 2, day: 29))
    #expect(BulgarianPersonalId.isValidProductionId("0042290000"))

    // Checksum remainder 10 -> check digit 0 (9005140070)
    let egnMod10 = try #require(BulgarianPersonalId.parse("9005140070"))
    #expect(egnMod10.kind == .egn)
    #expect(egnMod10.birthDate == BulgarianBirthDate(year: 1990, month: 5, day: 14))
}

@Test func bulgarianPersonalIdValidatesRealLNCh() throws {
    // Month 00 is not a valid EGN, checksum 22 % 10 = 2
    let lnch = try #require(BulgarianPersonalId.parse("1000000012"))
    #expect(lnch.kind == .lnch)
    #expect(lnch.value == "1000000012")
    #expect(lnch.birthDate == nil)
    #expect(BulgarianPersonalId.isValidProductionId("1000000012"))
    #expect(BulgarianPersonalId.parseEGN("1000000012") == nil)
    #expect(BulgarianPersonalId.parseLNCh("1000000012")?.kind == .lnch)
}

@Test func bulgarianPersonalIdRejectsInvalidDatesChecksumsAndShapes() {
    // Non-leap years Feb 29 (1900 and 1999)
    #expect(BulgarianPersonalId.parseEGN("0002290005") == nil)
    #expect(BulgarianPersonalId.parseEGN("9902290003") == nil)
    // Invalid month 13, 20, 33, 40, 53
    #expect(BulgarianPersonalId.parseEGN("9013146240") == nil)
    #expect(BulgarianPersonalId.parseEGN("9020146240") == nil)
    #expect(BulgarianPersonalId.parseEGN("9033146240") == nil)
    #expect(BulgarianPersonalId.parseEGN("9040146240") == nil)
    #expect(BulgarianPersonalId.parseEGN("9053146240") == nil)
    // Invalid day 31 in April
    #expect(BulgarianPersonalId.parseEGN("9004310000") == nil)
    // All-zero placeholder is never a valid production LNCh
    #expect(BulgarianPersonalId.parseLNCh("0000000000") == nil)
    #expect(!BulgarianPersonalId.isValidProductionId("0000000000"))
    // Bad EGN and LNCh checksums
    #expect(BulgarianPersonalId.parse("9005146248") == nil)
    #expect(BulgarianPersonalId.parse("1000000013") == nil)
    // Non-10-digit / non-ASCII inputs
    #expect(BulgarianPersonalId.parse("") == nil)
    #expect(BulgarianPersonalId.parse("123456789") == nil)
    #expect(BulgarianPersonalId.parse("12345678901") == nil)
    #expect(BulgarianPersonalId.parse("900514624A") == nil)
}

@Test func bulgarianPersonalIdRejectsSyntheticIDsInProductionAndAllowsOptIn() throws {
    // Impossible EGN test number (month 99, day 99, fails both EGN and LNCh checksums)
    #expect(BulgarianPersonalId.parseEGN("9099990001") == nil)
    #expect(BulgarianPersonalId.parseLNCh("9099990001") == nil)
    #expect(BulgarianPersonalId.parse("9099990001", allowSynthetic: false) == nil)
    #expect(!BulgarianPersonalId.isValidProductionId("9099990001"))
    #expect(BulgarianPersonalId.isSyntheticTestId("9099990001"))

    let syntheticEGN = try #require(BulgarianPersonalId.parse("9099990001", allowSynthetic: true))
    #expect(syntheticEGN == ParsedPersonalId(kind: .syntheticTest, value: "9099990001", birthDate: nil))

    // Legacy SYN-* prefix marker
    #expect(BulgarianPersonalId.parse("SYN-BG-0001", allowSynthetic: false) == nil)
    #expect(!BulgarianPersonalId.isValidProductionId("SYN-BG-0001"))
    #expect(BulgarianPersonalId.isSyntheticTestId("SYN-BG-0001"))

    let syntheticPrefix = try #require(BulgarianPersonalId.parse("SYN-BG-0001", allowSynthetic: true))
    #expect(syntheticPrefix == ParsedPersonalId(kind: .syntheticTest, value: "SYN-BG-0001", birthDate: nil))

    // A 10-digit string matching ??9999???? whose LNCh checksum happens to pass is a valid LNCh, NOT synthetic.
    #expect(BulgarianPersonalId.parseLNCh("9099990009")?.kind == .lnch)
    #expect(!BulgarianPersonalId.isSyntheticTestId("9099990009"))
}
