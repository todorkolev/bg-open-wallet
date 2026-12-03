import Foundation
import Testing
@testable import IOSWalletCore

@Test(arguments: [
    #"{"c_nonce":"first","c_nonce":"second"}"#,
    #"{"metadata":{"extensions":[{"nonce":"first","nonce":"second"}]}}"#,
    #"{"\u0061":1,"a":2}"#,
    #"{"\uD83D\uDE00":1,"😀":2}"#,
    #"{"caf\u00e9":1,"cafe\u0301":2}"#,
    "{\"caf\u{00E9}\":1,\"cafe\u{0301}\":2}",
    #"{"nested":{"caf\u00e9":1,"cafe\u0301":2}}"#,
    #"{"key":"\u００61"}"#,
    #"{"key":"\uD800"}"#,
    #"{"c_nonce":"n"}{}"#,
    #"{"key":[0,]}"#,
    #"{"number":01}"#,
    #"{"number":1.}"#,
])
func strictLiveResponseJSONRejectsInvalidSyntax(_ text: String) {
    #expect(throws: LiveWalletError.unexpectedResponse) { try LiveResponseJSON.object(Data(text.utf8)) }
}

@Test func strictLiveResponseJSONRejectsUTF8BOM() {
    let data = Data([0xEF, 0xBB, 0xBF]) + Data(#"{"c_nonce":"n"}"#.utf8)
    #expect(throws: LiveWalletError.unexpectedResponse) { try LiveResponseJSON.object(data) }
}

@Test func strictLiveResponseJSONAcceptsEscapesAndNestedValues() throws {
    let object = try LiveResponseJSON.object(Data(#" { "\u0061": {"items": [null, true, -1.2e+3, "\uD83D\uDE00"]} } "#.utf8))
    let extensionObject = try #require(object["a"] as? [String: Any])
    let items = try #require(extensionObject["items"] as? [Any])
    #expect(items.count == 4)
    #expect(items[0] is NSNull)
    #expect(items[2] as? Double == -1_200)
    #expect(items[3] as? String == "😀")
}
