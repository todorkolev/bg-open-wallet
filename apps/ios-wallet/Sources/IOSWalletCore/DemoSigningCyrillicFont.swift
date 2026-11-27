import Foundation

// The subset contains the Bulgarian sample document's glyphs. It is derived
// from Liberation Sans and renamed to Wallet Preview Sans under the OFL.
/*
Digitized data copyright (c) 2010 Google Corporation
	with Reserved Font Arimo, Tinos and Cousine.
Copyright (c) 2012 Red Hat, Inc.
	with Reserved Font Name Liberation.

This Font Software is licensed under the SIL Open Font License,
Version 1.1.

This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL

SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007

PREAMBLE The goals of the Open Font License (OFL) are to stimulate
worldwide development of collaborative font projects, to support the font
creation efforts of academic and linguistic communities, and to provide
a free and open framework in which fonts may be shared and improved in
partnership with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves.
The fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works.  The fonts and derivatives,
however, cannot be released under any other type of license.  The
requirement for fonts to remain under this license does not apply to
any document created using the fonts or their derivatives.



DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such.
This may include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components
as distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting ? in part or in whole ?
any of the components of the Original Version, by changing formats or
by porting the Font Software to a new environment.

"Author" refers to any designer, engineer, programmer, technical writer
or other person who contributed to the Font Software.


PERMISSION & CONDITIONS

Permission is hereby granted, free of charge, to any person obtaining a
copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,in
   Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
   redistributed and/or sold with any software, provided that each copy
   contains the above copyright notice and this license. These can be
   included either as stand-alone text files, human-readable headers or
   in the appropriate machine-readable metadata fields within text or
   binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
   Name(s) unless explicit written permission is granted by the
   corresponding Copyright Holder. This restriction only applies to the
   primary font name as presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
   Software shall not be used to promote, endorse or advertise any
   Modified Version, except to acknowledge the contribution(s) of the
   Copyright Holder(s) and the Author(s) or with their explicit written
   permission.

5) The Font Software, modified or unmodified, in part or in whole, must
   be distributed entirely under this license, and must not be distributed
   under any other license. The requirement for fonts to remain under
   this license does not apply to any document created using the Font
   Software.



TERMINATION
This license becomes null and void if any of the above conditions are not met.



DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT.  IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM OTHER
DEALINGS IN THE FONT SOFTWARE.
*/

enum DemoSigningCyrillicFont {
    private static let glyphs: [UInt32: Int] = [
        0x0020: 1,
        0x002E: 2,
        0x041F: 11,
        0x0422: 12,
        0x0430: 13,
        0x0432: 14,
        0x0434: 15,
        0x0435: 16,
        0x0437: 17,
        0x0438: 18,
        0x0439: 19,
        0x043A: 20,
        0x043C: 21,
        0x043D: 22,
        0x043E: 23,
        0x043F: 24,
        0x0440: 25,
        0x0441: 26,
        0x0442: 27,
        0x0443: 28,
        0x044F: 29,
    ]

    static func hexText(_ text: String) -> String {
        text.unicodeScalars.map { String(format: "%04X", glyphs[$0.value] ?? 0) }.joined()
    }

    // PDF composite font, CID font, font descriptor, font program and ToUnicode map.
    static func pdfObjects(startingAt first: Int) -> [String] {
        let font = Data(base64Encoded: base64Font, options: .ignoreUnknownCharacters)!
        let fontStream = WalletEncoding.lowercaseHex(font) + ">"
        let cmap = """
        /CIDInit /ProcSet findresource begin
        12 dict begin
        begincmap
        /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
        /CMapName /WalletPreviewSans-UCS def
        /CMapType 2 def
        1 begincodespacerange
        <0000> <FFFF>
        endcodespacerange
        21 beginbfchar
        <0001> <0020>
        <0002> <002E>
        <000B> <041F>
        <000C> <0422>
        <000D> <0430>
        <000E> <0432>
        <000F> <0434>
        <0010> <0435>
        <0011> <0437>
        <0012> <0438>
        <0013> <0439>
        <0014> <043A>
        <0015> <043C>
        <0016> <043D>
        <0017> <043E>
        <0018> <043F>
        <0019> <0440>
        <001A> <0441>
        <001B> <0442>
        <001C> <0443>
        <001D> <044F>
        endbfchar
        endcmap
        CMapName currentdict /CMap defineresource pop
        end
        end
        """
        return [
            "<< /Type /Font /Subtype /Type0 /BaseFont /WalletPreviewSans /Encoding /Identity-H "
                + "/DescendantFonts [\(first + 1) 0 R] /ToUnicode \(first + 4) 0 R >>",
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /WalletPreviewSans "
                + "/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> "
                + "/FontDescriptor \(first + 2) 0 R /CIDToGIDMap /Identity "
                + "/W [0 [750 278 278 611 556 500 556 556 556 500 722 719 611 556 531 583 556 458 559 559 438 688 552 556 542 556 500 458 500 542 333]] >>",
            "<< /Type /FontDescriptor /FontName /WalletPreviewSans /Flags 4 /FontBBox [-544 -303 1302 981] "
                + "/ItalicAngle 0 /Ascent 905 /Descent -212 /CapHeight 688 /StemV 80 /FontFile2 \(first + 3) 0 R >>",
            "<< /Filter /ASCIIHexDecode /Length \(fontStream.utf8.count) /Length1 \(font.count) >>\nstream\n\(fontStream)\nendstream",
            "<< /Length \(cmap.utf8.count) >>\nstream\n\(cmap)\nendstream",
        ]
    }

    private static let base64Font = """
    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
    AGMAbwBwAHkAcgBpAGcAaAB0ACAAKABjACkAIAAyADAAMQAwACAARwBvAG8AZwBsAGUAIABDAG8AcgBwAG8AcgBhAHQAaQBv
    AG4ALgAgAAoAQwBvAHAAeQByAGkAZwBoAHQAIAAoAGMAKQAgADIAMAAxADIAIABSAGUAZAAgAEgAYQB0ACwAIABJAG4AYwAu
    AFcAYQBsAGwAZQB0ACAAUAByAGUAdgBpAGUAdwAgAFMAYQBuAHMAUgBlAGcAdQBsAGEAcgBWAGUAcgBzAGkAbwBuACAAMgAu
    ADEALgA1AFcAYQBsAGwAZQB0AFAAcgBlAHYAaQBlAHcAUwBhAG4AcwBMAGkAYgBlAHIAYQB0AGkAbwBuACAAaQBzACAAYQAg
    AHQAcgBhAGQAZQBtAGEAcgBrACAAbwBmACAAUgBlAGQAIABIAGEAdAAsACAASQBuAGMALgAgAHIAZQBnAGkAcwB0AGUAcgBl
    AGQAIABpAG4AIABVAC4AUwAuACAAUABhAHQAZQBuAHQAIABhAG4AZAAgAFQAcgBhAGQAZQBtAGEAcgBrACAATwBmAGYAaQBj
    AGUAIABhAG4AZAAgAGMAZQByAHQAYQBpAG4AIABvAHQAaABlAHIAIABqAHUAcgBpAHMAZABpAGMAdABpAG8AbgBzAC4AQQBz
    AGMAZQBuAGQAZQByACAAQwBvAHIAcABvAHIAYQB0AGkAbwBuAFMAdABlAHYAZQAgAE0AYQB0AHQAZQBzAG8AbgBCAGEAcwBl
    AGQAIABvAG4AIABBAHIAaQBtAG8ALAAgAHcAaABpAGMAaAAgAHcAYQBzACAAZABlAHMAaQBnAG4AZQBkACAAYgB5ACAAUwB0
    AGUAdgBlACAATQBhAHQAdABlAHMAbwBuACAAYQBzACAAYQBuACAAaQBuAG4AbwB2AGEAdABpAHYAZQAsACAAcgBlAGYAcgBl
    AHMAaABpAG4AZwAgAHMAYQBuAHMAIABzAGUAcgBpAGYAIABkAGUAcwBpAGcAbgAgAHQAaABhAHQAIABpAHMAIABtAGUAdABy
    AGkAYwBhAGwAbAB5ACAAYwBvAG0AcABhAHQAaQBiAGwAZQAgAHcAaQB0AGgAIABBAHIAaQBhAGwhIgAuACAAQQByAGkAbQBv
    ACAAbwBmAGYAZQByAHMAIABpAG0AcAByAG8AdgBlAGQAIABvAG4ALQBzAGMAcgBlAGUAbgAgAHIAZQBhAGQAYQBiAGkAbABp
    AHQAeQAgAGMAaABhAHIAYQBjAHQAZQByAGkAcwB0AGkAYwBzACAAYQBuAGQAIAB0AGgAZQAgAHAAYQBuAC0ARQB1AHIAbwBw
    AGUAYQBuACAAVwBHAEwAIABjAGgAYQByAGEAYwB0AGUAcgAgAHMAZQB0ACAAYQBuAGQAIABzAG8AbAB2AGUAcwAgAHQAaABl
    ACAAbgBlAGUAZABzACAAbwBmACAAZABlAHYAZQBsAG8AcABlAHIAcwAgAGwAbwBvAGsAaQBuAGcAIABmAG8AcgAgAHcAaQBk
    AHQAaAAtAGMAbwBtAHAAYQB0AGkAYgBsAGUAIABmAG8AbgB0AHMAIAB0AG8AIABhAGQAZAByAGUAcwBzACAAZABvAGMAdQBt
    AGUAbgB0ACAAcABvAHIAdABhAGIAaQBsAGkAdAB5ACAAYQBjAHIAbwBzAHMAIABwAGwAYQB0AGYAbwByAG0AcwAuAGgAdAB0
    AHAAOgAvAC8AdwB3AHcALgBhAHMAYwBlAG4AZABlAHIAYwBvAHIAcAAuAGMAbwBtAC8AaAB0AHQAcAA6AC8ALwB3AHcAdwAu
    AGEAcwBjAGUAbgBkAGUAcgBjAG8AcgBwAC4AYwBvAG0ALwB0AHkAcABlAGQAZQBzAGkAZwBuAGUAcgBzAC4AaAB0AG0AbABM
    AGkAYwBlAG4AcwBlAGQAIAB1AG4AZABlAHIAIAB0AGgAZQAgAFMASQBMACAATwBwAGUAbgAgAEYAbwBuAHQAIABMAGkAYwBl
    AG4AcwBlACwAIABWAGUAcgBzAGkAbwBuACAAMQAuADEAaAB0AHQAcAA6AC8ALwBzAGMAcgBpAHAAdABzAC4AcwBpAGwALgBv
    AHIAZwAvAE8ARgBMAAMAAAAAAAD/vQCWAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAgAAgARAAH//wADAAEAAAAMAAAAAAAA
    AAIAAgAAAAIAAQALAB0AAQABAAAACgA6AEgABERGTFQAGmN5cmwAJGdyZWsAJGxhdG4AJAAEAAAAAP//AAAABAAAAAD//wAB
    AAAAAWtlcm4ACAAAAAEAAAABAAQAAgAIAAEACAABACIABAAAAAwAPgB0AIIArAC+ANgA9gEAARIBKAEuAUwAAQAMAAwADQAO
    ABAAEQAUABUAFwAZABoAGwAcAA0AAv8dAA3/pAAO/6YAEP+NABL/pgAU/6YAFf+mABf/YAAY/6YAGf+NABr/jQAc/40AHf+N
    AAMAEf/pABv/0wAc/+kACgAN/+kAD//pABD/6QAR/+kAFf/pABf/6QAa/+kAG//TABz/0wAd/+kABAAP/9MAEf/TABv/vAAc
    /+kABgAP/9MAEP/pABH/6QAX/+kAGv/pABz/6QAHAA0ALQAQABcAEQAXABcAFwAaABcAGwAXABwAFwACABH/6QAcABcABAAP
    /9MAEf/pABv/0wAc/+kABQAP/9EAEf/pABv/0wAc/+kAHf/pAAEAFwAXAAcAAv8dAA3/6QAP/7wAEP/pABf/6QAa/+kAHAAX
    AAkAAv8zAA3/6QAP/7wAEP/pABX/6QAX/+cAGf/pABr/6QAd/+kAAAABAAAACgBEAEYAB0RGTFQALGJvcG8ANmNvcHQANmN5
    cmwANmdyZWsANmhlYnIANmxhdG4ANgAEAAAAAP//AAAAAAAAAAAAAA==
    """
}
